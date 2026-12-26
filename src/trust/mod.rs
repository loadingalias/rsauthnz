//! Signed trust snapshots let a remote verifier check workloads or one human-owned agent without a lookup per request.
//! An agent verifier uses [`Profile::for_agent`], [`Draft::agent`], and [`Trust::check_agent`].
//!
//! The authority publishes a snapshot. [`Draft::read`] reads each issuer record and each registration record of the
//! store, custody signs [`Draft::to_be_signed`] with the trust root, and [`Draft::finish`] gives the snapshot: a
//! `COSE_Sign1` whose payload holds the authority, the time of the issue, each issuer with its current and previous
//! key, its audiences, and its ceiling, the generation and the revoked credentials of each workload, and the retired
//! set of the authority ([`crate::retire`]). A verifier refuses a snapshot whose set retires its root, and a credential
//! whose issuer key or `cnf` key has a retired algorithm, from its next snapshot. The root is a
//! [`Handle`]: an SLH-DSA root or a composite key. The signed bytes start with the CBOR array `["Signature1", ...]`, so
//! they never parse as the DER `TBSCertificate` that the same root signs.
//!
//! A verifier holds a [`Trust`]. The host declares the [`Freshness`]: the maximum age of a snapshot, the largest
//! uncertainty of a time reading, the revocation propagation objective, and the least time between two fetches. The
//! freshness of a snapshot comes from its signed time of issue, not from the time of its fetch. [`Trust::refresh`]
//! says when to fetch, and it gives one [`Ticket`] at a time, so concurrent requests make one fetch. The host fetches
//! with its own I/O and gives the bytes to [`Trust::install`], or the failure to [`Trust::fail`]. The core starts no
//! task.
//!
//! [`Trust::view`] gives the installed snapshot while it is fresh. A [`View`] gives the issuer of a credential and
//! checks its registration ([`View::admits`]), as [`workload::admits`] does with the store. Its reuse ends at
//! [`View::end`]: the issue plus the maximum age. A verifier with no refresh accepts a revoked credential for at most
//! [`Profile::residual`] after the issue of its snapshot.
//!
//! Each install is monotonic: a snapshot older than the installed one refuses, and so does another snapshot with the
//! same time of issue. The trust keeps the latest time that it saw, from each reading and from each snapshot, so a
//! wall-clock rollback of the injected time does not make an ended snapshot serve again.
//!
//! A [`KeySet`] holds the JWK set of an outside issuer, such as a SPIFFE trust domain, with the same freshness and the
//! same refresh. The set has no signature, so its age starts at the start of its fetch.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;

use crate::cbor::{self, Value};
use crate::cose::{self, Key, Sign1};
use crate::credential::{self, Serial, Subject};
use crate::crypto::{self, Primitive};
use crate::custody::Handle;
use crate::id::{Agent, Authority, Human, Id, Workload};
use crate::jose;
use crate::limits::{Limit, Limits, SignatureBudget};
use crate::retire::{self, Retired};
use crate::store::driver::{PAGE, Stamp};
use crate::store::{self, Kind, Record, Store};
use crate::time::{Reading, TimeError};
use crate::workload::{self, Admitted, Issuer, Registration};

/// The name of the payload form of a snapshot.
const FORM: &str = "rsauthnz.trust.snapshot.2";

mod agent;
pub use agent::{OfflineError, Read};

/// The host-protected restart record has three Unix times in nanoseconds and a SHA-256 digest.
pub const CHECKPOINT_BYTES: usize = 3 * 8 + 32;

#[derive(Debug)]
struct Accepted {
    snapshot: Option<Snapshot>,
    issued: u64,
    end: u64,
    digest: [u8; 32],
}

/// The tag of a `COSE_Sign1` (RFC 9052 section 2).
const SIGN1_TAG: u64 = 18;

/// The times that the host declares for its snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Freshness {
    /// The time after its issue at which a snapshot ends. A refresh is due after half of it.
    pub max_age: Duration,
    /// The largest uncertainty bound of a time reading. A reading with a larger bound, or with no bound, refuses.
    pub uncertainty: Duration,
    /// The revocation propagation objective: the longest time from the issue of a snapshot to the end of its reuse at
    /// each verifier. The maximum age plus the uncertainty must be within it.
    pub propagation: Duration,
    /// The least time from the start of a fetch to the start of the next one, after a failure or with no answer. At
    /// most half of the maximum age.
    pub retry: Duration,
}

impl Freshness {
    /// The times that keep the objective `propagation` with readings of an uncertainty of at most `uncertainty`. The
    /// maximum age is the rest of the objective, and the retry time is 1/60 of the maximum age.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn within(propagation: Duration, uncertainty: Duration) -> Self {
        let max_age = propagation.saturating_sub(uncertainty);
        Self {
            max_age,
            uncertainty,
            propagation,
            retry: Duration::from_nanos_u128(max_age.as_nanos() / 60),
        }
    }

    /// Refuses times that cannot keep their promises.
    fn check(&self) -> Result<(), Error> {
        let reach = self.max_age.checked_add(self.uncertainty);
        let valid = !self.max_age.is_zero()
            && !self.retry.is_zero()
            && self.retry <= self.max_age / 2
            && reach.is_some_and(|reach| reach <= self.propagation);
        valid.ok_or(Error::Freshness)
    }
}

/// The trust of a verifier: the authority of its snapshots, its root, its freshness, and the limits of each snapshot.
#[derive(Clone, Debug)]
pub struct Profile {
    authority: Id<Authority>,
    root: Handle,
    agent: Option<(Id<Human>, Id<Agent>)>,
    freshness: Freshness,
    limits: Limits,
}

impl Profile {
    /// The trust in the snapshots of `authority` that `root` signs, with `freshness`. `limits` bound the bytes, the
    /// items, and the issuer keys ([`Limits::keys`]) of each snapshot, and its signature checks.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Freshness`] if the maximum age or the retry time is zero, the retry time is more than half of the
    /// maximum age, or the maximum age plus the uncertainty is past the propagation objective.
    pub fn new(authority: Id<Authority>, root: Handle, freshness: Freshness, limits: Limits) -> Result<Self, Error> {
        freshness.check()?;
        Ok(Self {
            authority,
            root,
            agent: None,
            freshness,
            limits,
        })
    }

    /// Requires a signed grant snapshot for this owner and agent. An empty member means the agent has no access.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn for_agent(mut self, owner: Id<Human>, agent: Id<Agent>) -> Self {
        self.agent = Some((owner, agent));
        self
    }

    /// The residual window of offline use: the maximum age plus the uncertainty. A verifier that gets no new snapshot
    /// accepts a credential that a revocation ended for at most this time after the issue of its snapshot.
    #[must_use]
    pub const fn residual(&self) -> Duration {
        self.freshness.max_age.saturating_add(self.freshness.uncertainty)
    }
}

/// The installed trust of a verifier, and the state of its refresh. It is `Sync`: a server shares it in an `RwLock`, so
/// that each check takes [`Self::view`] under a read lock, and only [`Self::refresh`], [`Self::install`], and
/// [`Self::fail`] take the write lock.
#[derive(Debug)]
pub struct Trust {
    profile: Profile,
    accepted: Option<Accepted>,
    schedule: Schedule,
}

/// The identity of one fetch of a snapshot or a key set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ticket(u64);

/// What the host does after [`Trust::refresh`] or [`KeySet::refresh`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refresh {
    /// Fetch a snapshot, and give its bytes to [`Trust::install`], or its failure to [`Trust::fail`], with the ticket.
    /// For a key set, the same calls of [`KeySet`].
    Fetch(Ticket),
    /// A fetch is in flight, or the last one failed less than the retry time ago. Fetch nothing.
    Pending,
    /// The installed snapshot or key set is not due for a refresh.
    Fresh,
}

impl Trust {
    /// Starts a new verifier under `profile`. Each view refuses until the first install.
    /// After a restart, use [`Self::resume`] with the latest protected record.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn new(profile: Profile) -> Self {
        let schedule = Schedule::new(profile.freshness);
        Self {
            profile,
            accepted: None,
            schedule,
        }
    }

    /// Saves the accepted snapshot digest, its signed issue time, its exclusive deadline, and the highest check time.
    /// The host protects this record against replacement and rollback for this verifier profile.
    /// Save each advance before releasing a decision, including an expiry refusal.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn checkpoint(&self) -> Option<[u8; CHECKPOINT_BYTES]> {
        let mark = self.accepted.as_ref()?;
        let mut record = [0; CHECKPOINT_BYTES];
        record[..8].copy_from_slice(&mark.issued.to_be_bytes());
        record[8..16].copy_from_slice(&mark.end.to_be_bytes());
        record[16..24].copy_from_slice(&self.schedule.floor.load(Ordering::Relaxed).to_be_bytes());
        record[24..].copy_from_slice(&mark.digest);
        Some(record)
    }

    /// Resumes from the latest record that the host protected for this profile.
    /// Install the cached signed bytes or a newer snapshot before the first use.
    /// If the host lost the protected record, obtain fresh trust from the authority.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Form`] if the saved times cannot describe an accepted snapshot.
    pub fn resume(profile: Profile, protected: &[u8; CHECKPOINT_BYTES]) -> Result<Self, Error> {
        let number = |bytes: &[u8]| u64::from_be_bytes(bytes.try_into().expect("an eight-byte checkpoint field"));
        let issued = number(&protected[..8]);
        let end = number(&protected[8..16]);
        let floor = number(&protected[16..24]);
        (issued < end && issued <= floor).ok_or(Error::Form)?;
        let mut trust = Self::new(profile);
        trust.schedule.floor = AtomicU64::new(floor);
        trust.accepted = Some(Accepted {
            snapshot: None,
            issued,
            end,
            digest: protected[24..].try_into().expect("a SHA-256 digest"),
        });
        Ok(trust)
    }

    /// Whether to fetch a snapshot at `now`. A refresh is due with no snapshot, and after half of the maximum age of
    /// the installed one. One fetch is in flight at a time: each other call gives [`Refresh::Pending`] until the
    /// install, the failure, or the retry time after its start.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Time`] and [`Error::Uncertain`] for a reading with no bound or a larger bound than the declared
    /// uncertainty.
    pub fn refresh(&mut self, now: Reading) -> Result<Refresh, Error> {
        let due = self
            .accepted
            .as_ref()
            .filter(|mark| mark.snapshot.is_some())
            .map(|mark| Duration::from_nanos(mark.issued.midpoint(mark.end)));
        self.schedule.refresh(due, now)
    }

    /// Installs the snapshot `bytes` of the fetch `ticket` at `now`. The check verifies the signature of the root
    /// before it reads the payload. Then it refuses a snapshot of another authority, an older snapshot, another
    /// snapshot with the same time of issue, a snapshot from after `now`, and a snapshot past its maximum age. Only
    /// then does it make the issuer keys. A refusal keeps the installed snapshot, and it counts as a failed fetch.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check of the root, and one trusted key for
    /// each issuer key.
    ///
    /// # Errors
    ///
    /// [`Error::Ticket`] if `ticket` is not the fetch in flight. [`Error::Cose`] if the snapshot is not a
    /// `COSE_Sign1` within the limits, [`Error::Signature`] if the root did not sign it, [`Error::Form`] if the payload
    /// is not the form of a snapshot, and [`Error::Authority`], [`Error::Rollback`], [`Error::Inconsistent`],
    /// [`Error::Future`], and [`Error::Stale`] as above. [`Error::Limit`] for more issuer keys than [`Limits::keys`],
    /// and [`Error::Time`] and [`Error::Uncertain`] for the reading.
    pub fn install(&mut self, ticket: Ticket, bytes: &[u8], now: Reading) -> Result<(), Error> {
        let start = self.schedule.take(ticket)?;
        let installed = self.accept(bytes, now);
        self.schedule.settle(start, installed)
    }

    /// Ends the fetch `ticket`, which failed. The next fetch waits for the retry time after its start. Another ticket
    /// changes nothing.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    pub fn fail(&mut self, ticket: Ticket) {
        self.schedule.fail(ticket);
    }

    /// The installed snapshot at `now`, while it is fresh.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] with no snapshot, [`Error::Stale`] at or after the end of the installed one, and
    /// [`Error::Time`] or [`Error::Uncertain`] for an invalid reading.
    pub fn view(&self, now: Reading) -> Result<View<'_>, Error> {
        let latest = self.schedule.time(now)?;
        let mark = self.accepted.as_ref().ok_or(Error::Missing)?;
        let snapshot = mark.snapshot.as_ref().ok_or(Error::Missing)?;
        let end = Duration::from_nanos(mark.end);
        (latest < end).ok_or(Error::Stale)?;
        Ok(View {
            snapshot,
            end,
            issued: Duration::from_nanos(mark.issued),
            latest,
        })
    }

    /// The checks of [`Self::install`].
    fn accept(&mut self, bytes: &[u8], now: Reading) -> Result<(), Error> {
        let latest = now.latest()?;
        let now = self.schedule.time(now)?;
        let Profile {
            authority,
            root,
            limits,
            ..
        } = &self.profile;
        let sign1 = Sign1::decode(bytes, *limits).map_err(Error::Cose)?;
        // The protected `alg` only matches the algorithm of the root. An algorithm with no COSE identifier has none.
        (sign1.protected().get(1) == cose::alg(root.algorithm()).as_ref()).ok_or(Error::Signature)?;
        let message = cose::to_be_signed(sign1.protected_bytes(), sign1.payload());
        let signed = root
            .verify(&message, sign1.signature(), &mut SignatureBudget::new(limits))
            .map_err(Error::Limit)?;
        signed.ok_or(Error::Signature)?;
        let payload = cbor::decode(sign1.payload(), *limits).map_err(|error| Error::Cose(cose::Error::Cbor(error)))?;
        let Value::Array(items) = &payload else {
            return Err(Error::Form);
        };
        let [
            Value::Text(form),
            named,
            Value::Unsigned(issued),
            members @ ..,
            Value::Bytes(retired),
        ] = items.as_slice()
        else {
            return Err(Error::Form);
        };
        let retired = Retired::from_form(retired, *limits).ok_or(Error::Form)?;
        retired.check(root.algorithm(), None).map_err(Error::Retired)?;
        (Id::from_cbor(named).map_err(|_| Error::Form)? == *authority).ok_or(Error::Authority)?;
        let issued_time = Duration::from_nanos(*issued);
        let digest = crypto::sha256(bytes);
        let mut end = self.schedule.end(issued_time)?;
        if let Some(mark) = &self.accepted {
            (*issued >= mark.issued).ok_or(Error::Rollback)?;
            if *issued == mark.issued {
                (digest == mark.digest).ok_or(Error::Inconsistent)?;
                end = end.min(Duration::from_nanos(mark.end));
            }
        }
        (issued_time <= latest).ok_or(Error::Future)?;
        (now < end).ok_or(Error::Stale)?;
        if self
            .accepted
            .as_ref()
            .is_some_and(|mark| mark.issued == *issued && mark.snapshot.is_some())
        {
            return Ok(());
        }
        let snapshot = match (*form, &self.profile.agent, members) {
            (FORM, None, [Value::Array(issuers), Value::Array(workloads)]) => {
                Snapshot::read(issuers, workloads, retired, *limits)?
            }
            (agent::FORM, Some((owner, agent)), [named_owner, named_agent, member]) => {
                (Id::from_cbor(named_owner).map_err(|_| Error::Form)? == *owner
                    && Id::from_cbor(named_agent).map_err(|_| Error::Form)? == *agent)
                    .ok_or(Error::Authority)?;
                Snapshot {
                    members: Members::Agent(agent::member(member, authority, owner, agent, *limits)?.map(Box::new)),
                    retired,
                }
            }
            _ => return Err(Error::Form),
        };
        let end = u64::try_from(end.as_nanos()).map_err(|_| Error::Time(TimeError::Overflow))?;
        self.accepted = Some(Accepted {
            snapshot: Some(snapshot),
            issued: *issued,
            digest,
            end,
        });
        Ok(())
    }
}

/// The JWK set of an outside issuer, such as the JWT bundle of a SPIFFE trust domain or the key set of a cloud OpenID
/// Connect issuer, and the state of its refresh. The host fetches the set from the address that it configures for the
/// issuer, never from an address in a token, with its own I/O. It shares the set as it shares a [`Trust`].
///
/// A JWK set has no signature and no time of issue. So its age starts at the start of its fetch: the latest time of the
/// reading of [`Self::refresh`]. The set ends after the maximum age of the [`Freshness`]. Thus a key that the issuer
/// removes verifies for at most the maximum age plus two times the uncertainty after the start of the fetch. The
/// refresh, the one fetch at a time, and the retry are those of [`Trust`]. A token that names a key that the set lacks
/// asks for one more fetch ([`Self::unknown_key`]).
#[derive(Debug)]
pub struct KeySet {
    /// The profile of each algorithm of the set, with no key.
    profiles: Vec<jose::Profile>,
    /// The profiles with the keys of the installed set.
    keys: Refreshed<Vec<jose::Profile>>,
}

impl KeySet {
    /// The key set of the issuer of `profile`, with no set yet. Each install gives `profile` with the keys of the set
    /// that fit its algorithm, so the profile fixes the algorithm, the kind, the issuer, and the audience of each token.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Freshness`] for times that cannot keep their promises, as for [`Profile::new`].
    pub fn new(profile: jose::Profile, freshness: Freshness) -> Result<Self, Error> {
        Self::of(vec![profile], freshness)
    }

    /// The key set of the profiles `profiles`, one for each algorithm of one issuer, with no set yet.
    pub(crate) fn of(profiles: Vec<jose::Profile>, freshness: Freshness) -> Result<Self, Error> {
        Ok(Self {
            profiles,
            keys: Refreshed::new(freshness)?,
        })
    }

    /// Whether to fetch the set at `now`, as [`Trust::refresh`] gives it for a snapshot.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The errors of [`Trust::refresh`].
    pub fn refresh(&mut self, now: Reading) -> Result<Refresh, Error> {
        self.keys.refresh(now)
    }

    /// Whether to fetch the set at `now` because a token names a key that the set lacks, such as after a rotation of the
    /// keys of the issuer. It gives a fetch unless a fetch started less than the retry time ago, so a flood of tokens
    /// with unknown keys makes at most one fetch in each retry time.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The errors of [`Trust::refresh`].
    pub fn unknown_key(&mut self, now: Reading) -> Result<Refresh, Error> {
        self.keys.unknown(now)
    }

    /// Installs the JWK set `bytes` of the fetch `ticket` at `now`. A set past its maximum age refuses: the fetch
    /// started too long ago. A refusal keeps the installed set, and it counts as a failed fetch.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One trusted key for each key of the algorithm.
    ///
    /// # Errors
    ///
    /// [`Error::Ticket`] if `ticket` is not the fetch in flight. [`Error::KeySet`] if the set is not a JWK set within
    /// the bounds of [`jose::Profile::with_key_set`], or has no key of the algorithm of the profile. [`Error::Stale`] as
    /// above, and [`Error::Time`] and [`Error::Uncertain`] for the reading.
    pub fn install(&mut self, ticket: Ticket, bytes: &[u8], now: Reading) -> Result<(), Error> {
        let profiles = &self.profiles;
        self.keys.install(ticket, now, || {
            let mut keyed = Vec::with_capacity(profiles.len());
            for profile in profiles {
                let profile = profile.clone().with_key_set(bytes).map_err(Error::KeySet)?;
                if profile.has_keys() {
                    keyed.push(profile);
                }
            }
            (!keyed.is_empty()).ok_or(Error::KeySet(jose::Error::Key))?;
            Ok(keyed)
        })
    }

    /// Ends the fetch `ticket`, which failed, as [`Trust::fail`] does.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    pub fn fail(&mut self, ticket: Ticket) {
        self.keys.fail(ticket);
    }

    /// The profile with the keys of the installed set at `now`, while the set is fresh.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] with no set, [`Error::Stale`] at or after the end of the installed one, and [`Error::Time`]
    /// and [`Error::Uncertain`] for the reading.
    pub fn view(&self, now: Reading) -> Result<&jose::Profile, Error> {
        self.views(now)?.first().ok_or(Error::Missing)
    }

    /// The profiles with keys of the installed set at `now`, one for each algorithm with a key, while the set is fresh.
    pub(crate) fn views(&self, now: Reading) -> Result<&[jose::Profile], Error> {
        Ok(self.keys.view(now)?)
    }

    /// A new key set address ends the old keys and fetch. Keep the clock floor and ticket sequence.
    pub(crate) fn invalidate(&mut self) {
        self.keys.installed = None;
        let schedule = &mut self.keys.schedule;
        schedule.fetch = None;
        schedule.failed = None;
        schedule.started = None;
    }

    /// The profile of the first algorithm, with no key, which fixes the kind, the issuer, and the audience.
    pub(crate) fn profile(&self) -> &jose::Profile {
        self.profiles.first().expect("a key set has a profile")
    }
}

/// A fetched value. A signed deadline can shorten the maximum age from the start of the fetch.
#[derive(Debug)]
pub(crate) struct Refreshed<T> {
    /// The start of the fetch, the exclusive end and the value.
    installed: Option<(Duration, Duration, T)>,
    schedule: Schedule,
}

impl<T> Refreshed<T> {
    pub(crate) fn new(freshness: Freshness) -> Result<Self, Error> {
        freshness.check()?;
        Ok(Self {
            installed: None,
            schedule: Schedule::new(freshness),
        })
    }

    /// A refresh is due at half of the installed lifetime.
    pub(crate) fn refresh(&mut self, now: Reading) -> Result<Refresh, Error> {
        let due = self
            .installed
            .as_ref()
            .map(|(start, end, _)| *start + end.abs_diff(*start) / 2);
        self.schedule.refresh(due, now)
    }

    /// Whether to fetch at `now` although the value is not due: a fetch unless one started less than the retry time ago.
    pub(crate) fn unknown(&mut self, now: Reading) -> Result<Refresh, Error> {
        self.schedule.refresh_now(now)
    }

    /// Installs the value that `read` gives for the fetch `ticket` at `now`. A fetch that started the maximum age or more
    /// ago refuses before `read`. A refusal keeps the installed value, and it counts as a failed fetch.
    pub(crate) fn install<E: From<Error>>(
        &mut self,
        ticket: Ticket,
        now: Reading,
        read: impl FnOnce() -> Result<T, E>,
    ) -> Result<(), E> {
        self.install_until(ticket, now, Duration::MAX, read)
    }

    /// Check a reply before continuing a fetch that needs several documents.
    pub(crate) fn pending(&self, ticket: Ticket, now: Reading) -> Result<Duration, Error> {
        let (current, start) = self.schedule.fetch.ok_or(Error::Ticket)?;
        (current == ticket).ok_or(Error::Ticket)?;
        let time = self.schedule.time(now)?;
        (time < self.schedule.end(start)?).ok_or(Error::Stale)?;
        Ok(time)
    }

    pub(crate) fn install_until<E: From<Error>>(
        &mut self,
        ticket: Ticket,
        now: Reading,
        deadline: Duration,
        read: impl FnOnce() -> Result<T, E>,
    ) -> Result<(), E> {
        let start = self.schedule.take(ticket)?;
        let installed = (|| {
            let end = deadline.min(self.schedule.end(start)?);
            (self.schedule.time(now)? < end).ok_or(Error::Stale)?;
            self.installed = Some((start, end, read()?));
            Ok(())
        })();
        self.schedule.settle(start, installed)
    }

    /// Only for invalidating dependencies, even when the old value expired.
    pub(crate) fn previous(&self) -> Option<&T> {
        self.installed.as_ref().map(|(_, _, value)| value)
    }

    /// Ends the fetch `ticket`, which failed.
    pub(crate) fn fail(&mut self, ticket: Ticket) {
        self.schedule.fail(ticket);
    }

    /// The installed value at `now`, while it is fresh.
    pub(crate) fn view(&self, now: Reading) -> Result<&T, Error> {
        let now = self.schedule.time(now)?;
        let (_, end, value) = self.installed.as_ref().ok_or(Error::Missing)?;
        (now < *end).ok_or(Error::Stale)?;
        Ok(value)
    }
}

/// The refresh of one fetched source: the latest time that it saw, the fetch in flight, and the last failure.
#[derive(Debug)]
struct Schedule {
    freshness: Freshness,
    /// The latest time that the source saw, in nanoseconds since the Unix epoch: the latest permitted time of each bounded reading.
    /// It only grows.
    floor: AtomicU64,
    /// The fetch in flight, and the time of its start.
    fetch: Option<(Ticket, Duration)>,
    /// The start of the last fetch that failed.
    failed: Option<Duration>,
    /// The start of the last fetch, whatever its result.
    started: Option<Duration>,
    tickets: u64,
}

impl Schedule {
    const fn new(freshness: Freshness) -> Self {
        Self {
            freshness,
            floor: AtomicU64::new(0),
            fetch: None,
            failed: None,
            started: None,
            tickets: 0,
        }
    }

    /// Whether to fetch at `now`. A missing value is due immediately.
    fn refresh(&mut self, due: Option<Duration>, now: Reading) -> Result<Refresh, Error> {
        let now = self.time(now)?;
        let retry = self.freshness.retry;
        let waits = |start: Duration| start.checked_add(retry).is_none_or(|next| now < next);
        if self.fetch.is_some_and(|(_, start)| waits(start)) || self.failed.is_some_and(waits) {
            return Ok(Refresh::Pending);
        }
        if due.is_some_and(|due| now < due) {
            return Ok(Refresh::Fresh);
        }
        self.start(now)
    }

    /// Whether to fetch at `now` with no due time: a fetch unless one started less than the retry time ago.
    fn refresh_now(&mut self, now: Reading) -> Result<Refresh, Error> {
        let now = self.time(now)?;
        let retry = self.freshness.retry;
        if self
            .started
            .is_some_and(|start| start.checked_add(retry).is_none_or(|next| now < next))
        {
            return Ok(Refresh::Pending);
        }
        self.start(now)
    }

    /// Starts a fetch at `now`.
    fn start(&mut self, now: Duration) -> Result<Refresh, Error> {
        self.tickets = self.tickets.checked_add(1).ok_or(TimeError::Overflow)?;
        let ticket = Ticket(self.tickets);
        self.fetch = Some((ticket, now));
        self.started = Some(now);
        Ok(Refresh::Fetch(ticket))
    }

    /// Ends the fetch `ticket` for its install, and gives the time of its start.
    fn take(&mut self, ticket: Ticket) -> Result<Duration, Error> {
        let (current, start) = self.fetch.ok_or(Error::Ticket)?;
        (current == ticket).ok_or(Error::Ticket)?;
        self.fetch = None;
        Ok(start)
    }

    /// Gives `installed`, the result of the install of the fetch that started at `start`. A refusal counts as a failed
    /// fetch.
    fn settle<E>(&mut self, start: Duration, installed: Result<(), E>) -> Result<(), E> {
        self.failed = installed.is_err().then_some(start);
        installed
    }

    /// Ends the fetch `ticket`, which failed. Another ticket changes nothing.
    fn fail(&mut self, ticket: Ticket) {
        if let Some((current, start)) = self.fetch
            && current == ticket
        {
            self.fetch = None;
            self.failed = Some(start);
        }
    }

    /// The latest permitted time, including past readings. An expiry decision survives a clock rollback.
    fn time(&self, now: Reading) -> Result<Duration, Error> {
        let bound = now.bound().ok_or(Error::Time(TimeError::UnknownBound))?;
        (bound <= self.freshness.uncertainty).ok_or(Error::Uncertain)?;
        now.earliest()?;
        let latest = now.latest()?;
        let nanos = u64::try_from(latest.as_nanos()).map_err(|_| Error::Time(TimeError::Overflow))?;
        Ok(Duration::from_nanos(
            self.floor.fetch_max(nanos, Ordering::Relaxed).max(nanos),
        ))
    }

    /// The end of a value issued, or fetched, at `issued`.
    fn end(&self, issued: Duration) -> Result<Duration, Error> {
        issued
            .checked_add(self.freshness.max_age)
            .ok_or(Error::Time(TimeError::Overflow))
    }
}

/// An installed snapshot.
#[derive(Debug)]
struct Snapshot {
    members: Members,
    retired: Retired,
}

#[derive(Debug)]
enum Members {
    Workloads {
        issuers: BTreeMap<Id<Authority>, Issuer>,
        workloads: BTreeMap<Id<Workload>, Member>,
    },
    Agent(Option<Box<agent::Member>>),
}

/// A workload of a snapshot.
#[derive(Debug)]
struct Member {
    issuer: Id<Authority>,
    thumbprint: [u8; 32],
    generation: Serial,
    revoked: Vec<(Serial, Duration)>,
}

impl Snapshot {
    /// The workload members of the signed payload.
    fn read(issuers: &[Value<'_>], workloads: &[Value<'_>], retired: Retired, limits: Limits) -> Result<Self, Error> {
        // Each issuer has one or two keys, so the count bounds the work before the first trusted key.
        (issuers.len() <= limits.keys).ok_or(Error::Limit(Limit::Keys))?;
        let mut keys = 0_usize;
        let mut by_authority = BTreeMap::new();
        for issuer in issuers {
            let Value::Bytes(record) = issuer else {
                return Err(Error::Form);
            };
            let issuer = Issuer::from_record(record, limits).map_err(|_| Error::Form)?;
            keys = keys.saturating_add(issuer.keys());
            (keys <= limits.keys).ok_or(Error::Limit(Limit::Keys))?;
            let authority = issuer.authority().clone();
            by_authority
                .insert(authority, issuer)
                .is_none()
                .ok_or(Error::Inconsistent)?;
        }
        let mut by_workload = BTreeMap::new();
        for workload in workloads {
            let (workload, member) = member(workload)?;
            by_authority.contains_key(&member.issuer).ok_or(Error::Inconsistent)?;
            by_workload
                .insert(workload, member)
                .is_none()
                .ok_or(Error::Inconsistent)?;
        }
        Ok(Self {
            members: Members::Workloads {
                issuers: by_authority,
                workloads: by_workload,
            },
            retired,
        })
    }
}

/// The workload and the member of the form `[workload, issuer, thumbprint, generation, revoked]`.
fn member(value: &Value<'_>) -> Result<(Id<Workload>, Member), Error> {
    let Value::Array(items) = value else {
        return Err(Error::Form);
    };
    let [
        workload,
        issuer,
        Value::Bytes(thumbprint),
        generation,
        Value::Array(revoked),
    ] = items.as_slice()
    else {
        return Err(Error::Form);
    };
    (revoked.len() <= workload::REVOKED_MAX).ok_or(Error::Form)?;
    let revoked = revoked
        .iter()
        .map(|entry| match entry {
            Value::Array(pair) => match pair.as_slice() {
                [serial, Value::Unsigned(expires)] => Ok((
                    Serial(Stamp::from_cbor(serial).ok_or(Error::Form)?),
                    Duration::from_secs(*expires),
                )),
                _ => Err(Error::Form),
            },
            _ => Err(Error::Form),
        })
        .collect::<Result<_, _>>()?;
    let member = Member {
        issuer: Id::from_cbor(issuer).map_err(|_| Error::Form)?,
        thumbprint: (*thumbprint).try_into().map_err(|_| Error::Form)?,
        generation: Serial(Stamp::from_cbor(generation).ok_or(Error::Form)?),
        revoked,
    };
    Ok((Id::from_cbor(workload).map_err(|_| Error::Form)?, member))
}

/// A fresh snapshot.
#[derive(Debug)]
pub struct View<'t> {
    snapshot: &'t Snapshot,
    end: Duration,
    issued: Duration,
    latest: Duration,
}

impl View<'_> {
    /// The issuer `authority` of the snapshot, or `None` when it has none. [`Issuer::profile`] gives the profile that
    /// verifies its credentials for an audience.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn issuer(&self, authority: &Id<Authority>) -> Option<&Issuer> {
        let Members::Workloads { issuers, .. } = &self.snapshot.members else {
            return None;
        };
        issuers.get(authority)
    }

    /// Checks the verified workload credential `verified` against the registration of its workload in the snapshot, as
    /// [`workload::admits`] checks it against the store. Thus a credential that a rotation, a recovery, or a revocation
    /// before the issue of the snapshot ended refuses.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`workload::Error::Unregistered`] if the snapshot has no registration of the workload, and the errors of
    /// [`workload::admits`]. [`workload::Error::Retired`] if the retired set of the snapshot retires the issuer key or
    /// the `cnf` key of the credential.
    pub fn admits(&self, verified: &credential::Verified<'_, '_>) -> Result<(), workload::Error> {
        let Subject::Workload(name) = &verified.claims().subject else {
            return Err(workload::Error::Possession);
        };
        workload::accepted(&self.snapshot.retired, verified)?;
        let Members::Workloads { workloads, .. } = &self.snapshot.members else {
            return Err(workload::Error::Unregistered);
        };
        let member = workloads.get(name).ok_or(workload::Error::Unregistered)?;
        Admitted {
            issuer: &member.issuer,
            workload: name,
            thumbprint: &member.thumbprint,
            generation: member.generation,
            revoked: &member.revoked,
        }
        .admits(verified)
    }

    /// The retired set of the authority at the issue of the snapshot. A verifier of another credential of the authority
    /// checks its algorithms with [`Retired::check`].
    #[must_use]
    pub const fn retired(&self) -> &Retired {
        &self.snapshot.retired
    }

    /// The time of the issue of the snapshot, since the Unix epoch.
    #[must_use]
    pub const fn issued(&self) -> Duration {
        self.issued
    }

    /// The end of the reuse of the snapshot: its issue plus the maximum age. A check with it ends at this time, or at
    /// the end of its credential when that is earlier.
    #[must_use]
    pub const fn end(&self) -> Duration {
        self.end
    }
}

/// A snapshot that waits for the signature of the root.
pub struct Draft {
    root: Handle,
    protected: Vec<u8>,
    payload: Vec<u8>,
    limits: Limits,
}

impl Draft {
    /// The draft of the snapshot of `authority` at `issued`, from the records of `store`: each issuer record and each
    /// registration record, in pages of range reads. `root` is the handle of the trust root that signs it. The time of
    /// the issue is the earliest time of `issued`, so a snapshot never claims a later issue than its true one.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One range read for each page of each kind, and one
    /// trusted key for each issuer key.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] with [`Limit::Keys`] for more issuer keys than [`Limits::keys`], and with [`Limit::Items`] for
    /// more registrations than [`Limits::items`]. [`Error::Form`] if a record is not the form of its kind, and
    /// [`Error::Inconsistent`] if a registration names an issuer that the store has no record of.
    /// [`Error::Time`] if `issued` has no bound. [`Failure::Store`] if a read fails.
    pub async fn read<S: Store>(
        store: &mut S,
        authority: &Id<Authority>,
        root: &Handle,
        issued: Reading,
        limits: Limits,
    ) -> Result<Self, Failure<S::Error>> {
        let earliest = issued.earliest()?;
        let issued = u64::try_from(earliest.as_nanos()).map_err(|_| Error::Time(TimeError::Overflow))?;
        let issuers = records(store, Kind::Issuer, limits.keys, Limit::Keys).await?;
        let retired = store.read(&retire::key(authority)).await.map_err(Failure::Store)?;
        let retired = Retired::parse(retired.as_ref(), limits).ok_or(Error::Form)?.form();
        let registrations = records(store, Kind::Workload, limits.items, Limit::Items).await?;
        let mut keys = 0_usize;
        let mut authorities = Vec::with_capacity(issuers.len());
        for record in &issuers {
            let issuer = Issuer::from_record(&record.data, limits).map_err(|_| Error::Form)?;
            keys = keys.saturating_add(issuer.keys());
            (keys <= limits.keys).ok_or(Error::Limit(Limit::Keys))?;
            authorities.push(issuer.authority().clone());
        }
        let mut members = Vec::with_capacity(registrations.len());
        for record in &registrations {
            let (workload, key, generation, revoked) =
                Registration::fields(&record.data, limits).map_err(|_| Error::Form)?;
            let issuer = record.version.owner().clone();
            authorities.contains(&issuer).ok_or(Error::Inconsistent)?;
            let thumbprint = Key::decode(key, limits).map_err(|_| Error::Form)?.public.thumbprint();
            members.push((workload, issuer, thumbprint, generation, revoked));
        }
        let members = members
            .iter()
            .map(|(workload, issuer, thumbprint, generation, revoked)| {
                let revoked = revoked
                    .iter()
                    .map(|(serial, expires)| Value::Array(vec![serial.0.to_cbor(), Value::Unsigned(expires.as_secs())]))
                    .collect();
                Value::Array(vec![
                    workload.to_cbor(),
                    issuer.to_cbor(),
                    Value::Bytes(thumbprint),
                    generation.0.to_cbor(),
                    Value::Array(revoked),
                ])
            })
            .collect();
        let payload = Value::Array(vec![
            Value::Text(FORM),
            authority.to_cbor(),
            Value::Unsigned(issued),
            Value::Array(issuers.iter().map(|record| Value::Bytes(&record.data)).collect()),
            Value::Array(members),
            Value::Bytes(&retired),
        ]);
        Ok(Self::new(root, &payload, limits)?)
    }

    fn new(root: &Handle, payload: &Value<'_>, limits: Limits) -> Result<Self, Error> {
        let payload = cbor::encode(payload, limits).map_err(|error| Error::Cose(cose::Error::Cbor(error)))?;
        let protected = match cose::alg(root.algorithm()) {
            Some(alg) => cbor::encode(&Value::Map(vec![(Value::Unsigned(1), alg)]), Limits::FORM)
                .expect("a map of one label has no simple value"),
            None => Vec::new(),
        };
        Ok(Self {
            root: root.clone(),
            protected,
            payload,
            limits,
        })
    }

    /// The bytes that the root signs: the `Sig_structure` of RFC 9052 section 4.4.
    #[must_use]
    pub fn to_be_signed(&self) -> Vec<u8> {
        cose::to_be_signed(&self.protected, &self.payload)
    }

    /// Verifies `signature`, the signature of custody over [`Self::to_be_signed`], with the root. Then it gives the
    /// snapshot: a `COSE_Sign1` with the tag 18 and an empty unprotected bucket. The check charges `budget`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] if the signature does not verify with the root, and [`Error::Limit`] if the check costs
    /// more than `budget` has. [`Error::Cose`] if the signed message exceeds the limits of the draft.
    pub fn finish(self, signature: &[u8], budget: &mut SignatureBudget) -> Result<Vec<u8>, Error> {
        let signed = self
            .root
            .verify(&self.to_be_signed(), signature, budget)
            .map_err(Error::Limit)?;
        signed.ok_or(Error::Signature)?;
        let snapshot = Value::Tag(
            SIGN1_TAG,
            Box::new(Value::Array(vec![
                Value::Bytes(&self.protected),
                Value::Map(Vec::new()),
                Value::Bytes(&self.payload),
                Value::Bytes(signature),
            ])),
        );
        cbor::encode(&snapshot, self.limits).map_err(|error| Error::Cose(cose::Error::Cbor(error)))
    }
}

impl fmt::Debug for Draft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Draft")
            .field("root", &self.root)
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// Each record of `kind` in `store`, in pages, and at most `max` of them.
async fn records<S: Store>(
    store: &mut S,
    kind: Kind,
    max: usize,
    limit: Limit,
) -> Result<Vec<Record>, Failure<S::Error>> {
    let prefix = store::prefix(kind, &[]);
    let mut records = Vec::new();
    let mut after = None;
    loop {
        let page = store
            .range(&prefix, after.as_ref(), PAGE)
            .await
            .map_err(Failure::Store)?;
        let full = page.len() == PAGE.get();
        after = page.last().map(|(key, _)| key.clone());
        records.extend(page.into_iter().map(|(_, record)| record));
        (records.len() <= max).ok_or(Error::Limit(limit))?;
        if !full {
            return Ok(records);
        }
    }
}

/// The cause of a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The declared times cannot keep their promises: a zero maximum age or retry time, a retry time of more than half
    /// of the maximum age, or a maximum age plus uncertainty past the propagation objective.
    Freshness,
    /// The reading has no bound, or a time overflows.
    Time(TimeError),
    /// The bound of the reading is larger than the declared uncertainty.
    Uncertain,
    /// No snapshot is installed. Refresh first.
    Missing,
    /// The snapshot is at or after the end of its maximum age. Refresh.
    Stale,
    /// The retired set of the snapshot retires the algorithm of the root. Configure a root of an accepted algorithm.
    Retired(Primitive),
    /// The snapshot predates the accepted one, or the latest bound of a read moved backward.
    Rollback,
    /// The snapshot has the time of issue of the installed one and other bytes, or two members with one name, or a
    /// registration of an issuer that it does not hold.
    Inconsistent,
    /// The time of issue of the snapshot is after the time of the check.
    Future,
    /// The snapshot is of another authority.
    Authority,
    /// The root did not sign the snapshot, or its protected `alg` is not the algorithm of the root.
    Signature,
    /// The snapshot is not a `COSE_Sign1` within the limits.
    Cose(cose::Error),
    /// The payload or a record is not its form.
    Form,
    /// The snapshot or the store is larger than a bound of the limits.
    Limit(Limit),
    /// The ticket is not the fetch in flight.
    Ticket,
    /// The fetched JWK set is not valid within its bounds, or has no key of the algorithm of its profile.
    KeySet(jose::Error),
}

crate::store::converts!(Error: Time(TimeError));

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Freshness => f.write_str("the declared times of the trust are not valid"),
            Self::Time(error) => write!(f, "the time reading gave no value: {error}"),
            Self::Uncertain => f.write_str("the time reading is less certain than the declared uncertainty"),
            Self::Missing => f.write_str("no trust snapshot is installed"),
            Self::Stale => f.write_str("the trust snapshot is past its maximum age"),
            Self::Retired(primitive) => {
                write!(f, "the trust snapshot retires {primitive:?}, the algorithm of its root")
            }
            Self::Rollback => f.write_str("the snapshot or clock moved backward"),
            Self::Inconsistent => f.write_str("the trust snapshot is not consistent"),
            Self::Future => f.write_str("the trust snapshot is from after the time of the check"),
            Self::Authority => f.write_str("the trust snapshot is of another authority"),
            Self::Signature => f.write_str("the trust root did not sign the snapshot"),
            Self::Cose(error) => write!(f, "the trust snapshot is not a valid COSE_Sign1: {error}"),
            Self::Form => f.write_str("the trust snapshot or a record is not its form"),
            Self::Limit(limit) => write!(f, "the trust snapshot is larger than a bound: {limit:?}"),
            Self::Ticket => f.write_str("the ticket is not the fetch in flight"),
            Self::KeySet(error) => write!(f, "the fetched key set refused: {error}"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;

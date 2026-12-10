//! Algorithm retirement: when a signature primitive breaks, an operator retires it, and each credential, session, and
//! trust root that depends on it refuses at its next check. The design follows the split of policy and mechanism in
//! [NIST CSWP 39](https://doi.org/10.6028/NIST.CSWP.39).
//!
//! - **Retirement.** A retirement names a [`Primitive`] of the registry, such as ECDSA P-256, and an optional time of
//!   compromise ([`Retirements::retire`]). One audited commit writes the retired set of the authority ([`Retired`]).
//!   The set is an anchor of the authority, so a restore from an older snapshot keeps it.
//! - **No scan.** Each record that a signature established names its algorithm, and each online check reads the set
//!   in the same storage round trip as its own records ([`Store::read_keys`]). The check compares the primitives of
//!   the algorithm with the set ([`Retired::check`]), so a retirement reads and writes no other record.
//! - **Time of compromise.** A signature that a check verifies now refuses after any retirement of its primitive: it
//!   cannot prove when it was made. A session that a sign-in established before the time of compromise keeps its
//!   validity, and a later one ends.
//! - **Composites.** A composite stays valid while one of its components stays accepted, because both signatures must
//!   verify. Its evidence then names the remaining guarantee, such as post-quantum only.
//! - **Issuer keys.** An emergency rotation of the issuer key of a site ([`crate::auth`]) adds the replaced key to the
//!   set by its COSE Key Thumbprint, with its time of compromise. Each check of an artifact of that key then refuses,
//!   except a credential that a record pins and that the key signed before the time of compromise, such as the
//!   credential of a CLI binding ([`Retired::issuer_accepts`]).
//! - **Paths to enroll again.** A recovery code is a keyed digest, so it depends on no public-key algorithm, and it
//!   installs a passkey of an accepted algorithm. An agent rotates its key under its accepted composite.
//!
//! A retirement needs at least one sound primitive. A broken hash or key exchange needs new digests or keys, which no
//! retirement can make from stored data.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscrypto::ChaCha20Rng;

use crate::authz;
use crate::cbor::{self, Value};
use crate::crypto::{self, Algorithm, Authentication, Primitive};
use crate::id::{Action, Authority, AuthorityVersion, Id};
use crate::limits::Limits;
use crate::store::driver::{self, Driver, Plan};
use crate::store::journal::Role;
use crate::store::{Kind, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Change, Dependency, Key, OperationId, Proposal, Recover, Recovery};

/// The first item of the record form of a retired set, and the domain of its key.
const FORM: &str = "rsauthnz.retired.1";

/// The action of a retirement: `rsauthnz:algorithm.retire`. An application permits it to its operators in its
/// authorization policy.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn action() -> Id<Action> {
    Id::new("rsauthnz", "algorithm.retire").expect("a valid identifier")
}

/// The retirement of one primitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Retirement {
    /// The retired primitive.
    pub primitive: Primitive,
    /// The time of compromise, as the time since the Unix epoch, in whole seconds: a session that a sign-in with the
    /// primitive established before it keeps its validity. `None` ends each one.
    pub compromise: Option<Duration>,
}

/// The most issuer keys that a retired set names: the bound of the keys of the issuer record of a site.
pub const KEYS_MAX: usize = 7;

/// The retired set of an authority: at most one retirement of each primitive, in the order of the primitives, and at
/// most [`KEYS_MAX`] retired issuer keys, in the order of their thumbprints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Retired {
    retirements: Vec<Retirement>,
    /// The COSE Key Thumbprint of each retired issuer key, and its time of compromise in whole seconds.
    pub(crate) keys: Vec<([u8; 32], Duration)>,
    /// The version of the record, or `None` for an authority that retired nothing.
    version: Option<AuthorityVersion>,
}

impl Retired {
    /// The retirements of the set.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn retirements(&self) -> &[Retirement] {
        &self.retirements
    }

    /// The authentication that a signature of `algorithm` still gives under the set, or the retired primitive that
    /// refuses it. `established` is the time at which a signature established the authority of a stored record, such
    /// as the sign-in of a session, or `None` for a signature that the caller verifies now. A retired primitive counts
    /// for a signature of now, and for an establishment at or after its time of compromise.
    ///
    /// A composite gives its full authentication while each component is accepted, and the authentication of the
    /// accepted component while one is: [`Authentication::PostQuantum`] after a retirement of its classical component.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The retired primitive when each primitive of `algorithm` is retired.
    pub fn check(&self, algorithm: Algorithm, established: Option<Duration>) -> Result<Authentication, Primitive> {
        let retired = |primitive: Primitive| {
            self.retirements.iter().any(|retirement| {
                retirement.primitive == primitive
                    && match (retirement.compromise, established) {
                        (Some(compromise), Some(established)) => established >= compromise,
                        _ => true,
                    }
            })
        };
        let primitives = algorithm.primitives();
        let mut accepted = primitives.iter().copied().filter(|primitive| !retired(*primitive));
        let Some(first) = accepted.next() else {
            return Err(primitives[0]);
        };
        Ok(match accepted.next() {
            Some(_) => algorithm.report().authentication,
            None if primitives.len() == 1 => algorithm.report().authentication,
            None if first.post_quantum() => Authentication::PostQuantum,
            None => Authentication::Classical,
        })
    }

    /// Whether the set accepts an artifact of the issuer key with the COSE Key Thumbprint `kid`. `pinned` is the issue
    /// time of an artifact whose exact bytes a record holds, such as the credential of a CLI binding, or `None` for
    /// another artifact. A retired key accepts only a pinned artifact from before its time of compromise.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn issuer_accepts(&self, kid: &[u8; 32], pinned: Option<Duration>) -> bool {
        self.keys
            .iter()
            .find(|(key, _)| key == kid)
            .is_none_or(|(_, compromise)| pinned.is_some_and(|issued| issued < *compromise))
    }

    /// Whether the set retires no primitive of `algorithm` for a signature of now.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn accepts(&self, algorithm: Algorithm) -> bool {
        !algorithm.primitives().iter().any(|primitive| {
            self.retirements
                .iter()
                .any(|retirement| retirement.primitive == *primitive)
        })
    }

    /// The dependency of a proposal that read the set of `key`: its version, or its absence.
    pub(crate) fn dependency(&self, key: Key) -> Dependency {
        match &self.version {
            Some(version) => Dependency::Version(key, version.clone()),
            None => Dependency::Absent(key),
        }
    }

    /// The set of the record `record`, `["rsauthnz.retired.1", [[primitive, compromise], ...]]` with the number of each
    /// primitive and its time of compromise in whole seconds or null, and a third item `[[kid, compromise], ...]` when
    /// the set retires an issuer key, or the empty set for no record. `None` for another form within `limits`.
    pub(crate) fn parse(record: Option<&Record>, limits: Limits) -> Option<Self> {
        let Some(record) = record else {
            return Some(Self::default());
        };
        let mut retired = Self::from_form(&record.data, limits)?;
        retired.version = Some(record.version.clone());
        Some(retired)
    }

    /// The set of the record form `data`, with no version, such as the set of a trust snapshot.
    pub(crate) fn from_form(data: &[u8], limits: Limits) -> Option<Self> {
        let value = cbor::decode(data, limits).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let (listed, keys) = match items.as_slice() {
            [Value::Text(FORM), Value::Array(listed)] => (listed, &[][..]),
            [Value::Text(FORM), Value::Array(listed), Value::Array(keys)] if !keys.is_empty() => (listed, &keys[..]),
            _ => return None,
        };
        (keys.len() <= KEYS_MAX).then_some(())?;
        let keys = keys.iter().map(|key| match key {
            Value::Array(pair) => match pair.as_slice() {
                [Value::Bytes(kid), Value::Unsigned(compromise)] => {
                    Some(((*kid).try_into().ok()?, Duration::from_secs(*compromise)))
                }
                _ => None,
            },
            _ => None,
        });
        let keys: Vec<([u8; 32], Duration)> = keys.collect::<Option<_>>()?;
        keys.is_sorted_by(|a, b| a.0 < b.0).then_some(())?;
        (listed.len() <= Primitive::ALL.len()).then_some(())?;
        let mut retirements = Vec::with_capacity(listed.len());
        for item in listed {
            let Value::Array(fields) = item else {
                return None;
            };
            let [Value::Unsigned(primitive), compromise] = fields.as_slice() else {
                return None;
            };
            let compromise = match compromise {
                Value::Null => None,
                Value::Unsigned(seconds) => Some(Duration::from_secs(*seconds)),
                _ => return None,
            };
            retirements.push(Retirement {
                primitive: Primitive::from_number(*primitive)?,
                compromise,
            });
        }
        // One retirement of each primitive, in their order.
        retirements
            .is_sorted_by(|a, b| a.primitive < b.primitive)
            .then_some(())?;
        Some(Self {
            retirements,
            keys,
            version: None,
        })
    }

    /// The record form of the set.
    pub(crate) fn form(&self) -> Box<[u8]> {
        let listed = self
            .retirements
            .iter()
            .map(|retirement| {
                Value::Array(vec![
                    Value::Unsigned(retirement.primitive.number()),
                    retirement
                        .compromise
                        .map_or(Value::Null, |compromise| Value::Unsigned(compromise.as_secs())),
                ])
            })
            .collect();
        let mut form = vec![Value::Text(FORM), Value::Array(listed)];
        if !self.keys.is_empty() {
            let keys = self
                .keys
                .iter()
                .map(|(kid, compromise)| Value::Array(vec![Value::Bytes(kid), Value::Unsigned(compromise.as_secs())]));
            form.push(Value::Array(keys.collect()));
        }
        cbor::encode(&Value::Array(form), Limits::FORM)
            .expect("the form has no map and no simple value")
            .into_boxed_slice()
    }

    /// Adds to `proposal` the write of this set at `key`, the key of the set of `authority`, after its read at the
    /// version of the set, and names the set as an anchor of the authority in `plan`.
    pub(crate) fn write(
        &self,
        key: Key,
        authority: &Id<Authority>,
        proposal: &mut Proposal,
        plan: &mut Plan,
        driver: &mut Driver,
    ) -> Result<(), Error> {
        let serial = match &self.version {
            Some(version) => {
                plan.replaced.push(key.clone());
                driver.allocate_after(version)
            }
            None => driver.allocate(),
        };
        let serial = serial.map_err(Error::Driver)?;
        let version =
            AuthorityVersion::new(authority.clone(), &serial.to_be_bytes()).expect("a coordinate of 8 bytes is valid");
        proposal
            .change(Change::Write {
                key: key.clone(),
                version,
                end: None,
                data: self.form(),
            })
            .map_err(Error::Transition)?;
        plan.anchors.push((key, Role::Authority(authority.clone())));
        Ok(())
    }
}

/// The key of the retired set of `authority`: [`Kind::Retired`] with the SHA-256 digest of the canonical CBOR form
/// `["rsauthnz.retired.1", authority]`. A check on the explicit path reads it in the same store call as its own
/// records ([`Store::read_keys`]), and gives the record to [`read`].
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn key(authority: &Id<Authority>) -> Key {
    let form = cbor::encode(
        &Value::Array(vec![Value::Text(FORM), authority.to_cbor()]),
        Limits::FORM,
    )
    .expect("the form of an identifier has no map and no simple value");
    Kind::Retired
        .key(&crypto::sha256(&form))
        .expect("a key of 33 bytes is valid")
}

/// The retired set of the record `record` of the key of [`key`], as a read gives it: the empty set for no record.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
///
/// # Errors
///
/// [`Error::Record`] for a record with no valid form within `limits`.
pub fn read(record: Option<&Record>, limits: Limits) -> Result<Retired, Error> {
    Retired::parse(record, limits).ok_or(Error::Record)
}

/// The retirements of one authority.
#[derive(Clone, Debug)]
pub struct Retirements {
    authority: Id<Authority>,
    limits: Limits,
}

impl Retirements {
    /// The retirements of `authority`, whose records are within `limits`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn new(authority: Id<Authority>, limits: Limits) -> Self {
        Self { authority, limits }
    }

    /// The current retired set of the authority.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] if the record has no valid form, and [`Failure::Store`] if the read fails.
    pub async fn read<S: Store>(&self, store: &mut S) -> Result<Retired, Failure<S::Error>> {
        let record = store.read(&key(&self.authority)).await.map_err(Failure::Store)?;
        Ok(read(record.as_ref(), self.limits)?)
    }

    /// Proposes the retirement `retirement` by the operator of `operator`: the scope of [`action`] that the
    /// authorization policy of the application gave the operator ([`authz::check`]). The commit writes the retired set
    /// with the retirement, at the version that the proposal read. It reads the policy version of the permit, and its
    /// deadline is the deadline of the scope. Add other gates of the application to the proposal, such as a fresh user
    /// verification. Its audit names the operator and the retirement. The plan names the set as an anchor of the
    /// authority, so the restore journal keeps it.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Scope`] if `operator` is a scope of another action. [`Error::Already`] if the set retires the
    /// primitive already, and [`Error::Compromise`] for a time of compromise after `now`. [`Error::Record`] if the
    /// record has no valid form, [`Error::Time`] if `now` has no bound, [`Error::Driver`] if the driver does not
    /// serve, and [`Error::Transition`] for the proposal. [`Failure::Store`] if the read fails.
    pub async fn retire<S: Store>(
        &self,
        store: &mut S,
        operator: &authz::Checked,
        retirement: Retirement,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        (operator.permit().action == action()).ok_or(Error::Scope)?;
        let latest = now.latest().map_err(Error::Time)?;
        let retirement = Retirement {
            compromise: retirement.compromise.map(|time| Duration::from_secs(time.as_secs())),
            ..retirement
        };
        retirement
            .compromise
            .is_none_or(|compromise| compromise <= latest)
            .ok_or(Error::Compromise)?;
        let key = key(&self.authority);
        let mut retired = self.read(store).await?;
        let at = retired
            .retirements
            .binary_search_by(|held| held.primitive.cmp(&retirement.primitive));
        let Err(at) = at else {
            return Err(Error::Already.into());
        };
        let audit = Audit {
            actor: operator.evidence().subject().clone(),
            action: action(),
            time: now,
        };
        let request = Value::Array(vec![
            self.authority.to_cbor(),
            Value::Unsigned(retirement.primitive.number()),
            retirement
                .compromise
                .map_or(Value::Null, |compromise| Value::Unsigned(compromise.as_secs())),
        ]);
        let mut proposal =
            Proposal::start(OperationId::random(random), audit, &request, self.limits).map_err(Error::Transition)?;
        proposal
            .read(retired.dependency(key.clone()))
            .map_err(Error::Transition)?;
        proposal
            .read(Dependency::Policy(operator.permit().version.clone()))
            .map_err(Error::Transition)?;
        proposal.until(operator.deadline());
        let mut plan = Plan::default();
        retired.retirements.insert(at, retirement);
        retired.write(key, &self.authority, &mut proposal, &mut plan, driver)?;
        Ok((proposal, plan))
    }
}

/// The cause of a refused retirement. No error holds a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The scope of the operator is of another action than [`action`].
    Scope,
    /// The set retires the primitive already.
    Already,
    /// The time of compromise is after the latest time of the reading.
    Compromise,
    /// The record of the set has no valid form. Restore the store from a snapshot.
    Record,
    /// The reading of the time has no bound. Use a reading with a bound.
    Time(TimeError),
    /// The commit driver does not serve.
    Driver(driver::Error),
    /// The proposal refuses. The error gives the recovery.
    Transition(transition::Error),
}

impl Recover for Error {
    /// Read the set again after a change of it, and refuse each other cause.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Scope | Self::Already | Self::Compromise | Self::Record | Self::Time(_) => Recovery::Refuse,
            Self::Driver(error) => error.recovery(),
            Self::Transition(error) => error.recovery(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Scope => f.write_str("the scope of the operator is of another action"),
            Self::Already => f.write_str("the authority retired the primitive already"),
            Self::Compromise => f.write_str("the time of compromise is in the future"),
            Self::Record => f.write_str("the record of the retired set has no valid form"),
            Self::Time(error) => write!(f, "the time refused: {error}"),
            Self::Driver(error) => write!(f, "the commit driver refused: {error}"),
            Self::Transition(error) => write!(f, "the proposal refused: {error}"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;

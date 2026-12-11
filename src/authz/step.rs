//! The decision of a policy in steps: each step names the keys of the records that it needs, and the check reads them
//! from one store state.

use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use super::{Permit, Policy, Request};
use crate::id::AuthorityVersion;
use crate::store::{self, Failure, Record, Store};
use crate::transition::{Dependency, Key};

/// The most steps of one decision that read records ([`Step::Read`]).
pub const STEPS_MAX: usize = 4;

/// The most keys that one step of a decision names ([`Step::Read`]).
pub const STEP_KEYS_MAX: usize = 4;

/// One step of a decision ([`Policy::step`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The decision needs the records of these keys: from 1 to [`STEP_KEYS_MAX`] keys that no earlier step named. The
    /// check reads them with each key of the earlier steps from one store state, and calls the next step with all of
    /// them.
    Read(Vec<Key>),
    /// The decision: the permit of the request, or `None` when the policy does not permit it.
    Decide(Option<Permit>),
}

/// The records of each key that the earlier steps of a decision named, from one store state ([`Policy::step`]).
#[derive(Clone, Copy, Debug)]
pub struct Records<'a>(&'a [(Key, Option<Record>)]);

impl<'a> Records<'a> {
    /// The records of no step: the input of the first step.
    pub(crate) const NONE: Self = Self(&[]);

    /// The record of `key`: `None` when no earlier step named `key`, and `Some(None)` when no record has the key.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). A search of at most
    /// [`STEPS_MAX`] × [`STEP_KEYS_MAX`] keys.
    #[must_use]
    pub fn get(&self, key: &Key) -> Option<Option<&'a Record>> {
        self.0
            .iter()
            .find(|(named, _)| named == key)
            .map(|(_, record)| record.as_ref())
    }
}

/// The cause of a decision that the check cannot finish. For each cause, the recovery is to refuse the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undecided {
    /// The decision needs more than [`STEPS_MAX`] steps that read, or a step names no key, more than
    /// [`STEP_KEYS_MAX`] keys, or a key that the decision named before. The check refuses before the next read.
    Bound,
    /// The decision needs a record, and the check reads no store, such as an offline grant check
    /// ([`Trust::check_agent`](crate::trust::Trust::check_agent)) or [`check`](super::check).
    Store,
}

impl fmt::Display for Undecided {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bound => f.write_str("the decision of the policy passes the bounds of its steps"),
            Self::Store => f.write_str("the decision of the policy needs a record, and the check reads no store"),
        }
    }
}

impl core::error::Error for Undecided {}

/// A decision of the policy: its version, the permit or `None`, and each record that its steps read, at its version
/// or absent.
#[derive(Debug)]
pub(crate) struct Decision<'p> {
    pub(crate) version: &'p AuthorityVersion,
    pub(crate) permit: Option<Permit>,
    pub(crate) reads: Reads,
}

/// Each record that a decision read: its key, and its version, or `None` for an absent record.
pub(crate) type Reads = Vec<(Key, Option<AuthorityVersion>)>;

impl Decision<'_> {
    /// The end of the permit for `request`, or `None` when the policy does not permit it, the permit is of another
    /// request or version, or it ends at or before `latest`.
    pub(crate) fn expires(&self, request: &Request<'_>, latest: Duration) -> Option<Duration> {
        self.permit
            .as_ref()
            .filter(|permit| {
                permit.principal == *request.principal
                    && permit.action == *request.action
                    && permit.resource == *request.resource
                    && permit.version == *self.version
                    && latest < permit.expires
            })
            .map(|permit| permit.expires)
    }
}

/// The dependency of each record of `reads`, for the proposal of the scope of the decision.
pub(crate) fn dependencies(reads: &Reads) -> impl Iterator<Item = Dependency> + '_ {
    reads.iter().map(|(key, version)| match version {
        Some(version) => Dependency::Version(key.clone(), version.clone()),
        None => Dependency::Absent(key.clone()),
    })
}

/// The decision of `policy` for `request` with no store: the first step, which must decide.
///
/// # Errors
///
/// [`Undecided::Store`] when the first step needs a record.
pub(crate) fn unread<'p>(policy: &'p (impl Policy + ?Sized), request: &Request<'_>) -> Result<Decision<'p>, Undecided> {
    match policy.step(request, Records::NONE) {
        Step::Decide(permit) => Ok(Decision {
            version: policy.version(),
            permit,
            reads: Vec::new(),
        }),
        Step::Read(_) => Err(Undecided::Store),
    }
}

/// The decision of `policy` for `request` in steps, and the records of `joined`. Each read takes `joined` and each key
/// of the decision from one store state, so the first read of a decision joins the read of its check, and the last read
/// gives the whole decision from one state. With no key to read, the call reads only `joined`, and nothing for no
/// `joined`.
///
/// # Errors
///
/// [`Undecided::Bound`] before a read over the bounds. [`Failure::Store`] if a read fails.
pub(crate) async fn decide<'p, S: Store, R: From<Undecided>, const J: usize>(
    store: &mut S,
    policy: &'p (impl Policy + ?Sized),
    request: &Request<'_>,
    joined: [&Key; J],
) -> Result<([Option<Record>; J], Decision<'p>), Failure<R, S::Error>> {
    let mut records: Vec<(Key, Option<Record>)> = Vec::new();
    let mut joined_records = None;
    let mut steps = 0;
    loop {
        let keys = match policy.step(request, Records(&records)) {
            Step::Decide(permit) => {
                let joined = match joined_records {
                    Some(joined) => joined,
                    None if J == 0 => core::array::from_fn(|_| None),
                    None => store.read_keys(joined).await.map_err(Failure::Store)?,
                };
                let reads = records
                    .into_iter()
                    .map(|(key, record)| (key, record.map(|record| record.version)))
                    .collect();
                let version = policy.version();
                return Ok((joined, Decision { version, permit, reads }));
            }
            Step::Read(keys) => keys,
        };
        let fresh = keys.iter().enumerate().all(|(at, key)| {
            !keys.get(..at).is_some_and(|earlier| earlier.contains(key)) && !records.iter().any(|(read, _)| read == key)
        });
        let bounded = steps < STEPS_MAX && (1..=STEP_KEYS_MAX).contains(&keys.len());
        (fresh && bounded).ok_or(Failure::Refused(Undecided::Bound.into()))?;
        steps += 1;
        let all: Vec<&Key> = joined
            .iter()
            .copied()
            .chain(records.iter().map(|(key, _)| key))
            .chain(&keys)
            .collect();
        let mut read = store::read_many(store, &all).await.map_err(Failure::Store)?;
        let decided = read.split_off(J);
        joined_records = Some(read.try_into().expect("the read gives one record for each key"));
        let named = records.into_iter().map(|(key, _)| key).chain(keys);
        records = named.zip(decided).collect();
    }
}

/// The records of `joined`, and whether each record of `reads` is still at the version that its decision read, from one
/// store state. With no read, the call reads only `joined`, and nothing for no `joined`.
///
/// # Errors
///
/// The error of the binding if the read fails.
pub(crate) async fn reread<S: Store, const J: usize>(
    store: &mut S,
    joined: [&Key; J],
    reads: &Reads,
) -> Result<([Option<Record>; J], bool), S::Error> {
    if reads.is_empty() {
        if J == 0 {
            return Ok((core::array::from_fn(|_| None), true));
        }
        return Ok((store.read_keys(joined).await?, true));
    }
    let all: Vec<&Key> = joined.iter().copied().chain(reads.iter().map(|(key, _)| key)).collect();
    let mut read = store::read_many(store, &all).await?;
    let current = read.split_off(J);
    let held = current
        .iter()
        .zip(reads)
        .all(|(record, (_, version))| record.as_ref().map(|record| &record.version) == version.as_ref());
    Ok((read.try_into().expect("the read gives one record for each key"), held))
}

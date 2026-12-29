//! The decision of a policy in steps: each step names the keys of the records that it needs, and the check reads them
//! from one store state.

use alloc::vec::Vec;
use core::fmt;
use core::slice;
use core::time::Duration;

use super::{Permit, Policy, Request};
use crate::id::AuthorityVersion;
use crate::store::{self, Failure, READ_KEYS_MAX, Record, Store};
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
    /// them. A check of several permissions takes one step of each decision at a time, and each decision then gets the
    /// records of all of them.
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
    /// The decision needs more than [`STEPS_MAX`] steps that read, or a step names more than [`STEP_KEYS_MAX`] keys, or
    /// only keys that an earlier step named. Or the decisions of one check need more records than one read takes
    /// ([`READ_KEYS_MAX`]). The check refuses before the next read.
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

/// A decision of the policy for one request: the version of the policy, and the permit or `None`.
#[derive(Debug)]
pub(crate) struct Decision<'p> {
    pub(crate) version: &'p AuthorityVersion,
    pub(crate) permit: Option<Permit>,
}

/// Each record that the steps of a decision read: its key, and its version, or `None` for an absent record.
pub(crate) type Reads = Vec<(Key, Option<AuthorityVersion>)>;

impl Decision<'_> {
    /// The permit for `request`, or `None` when the policy does not permit it, or the permit does not serve it
    /// ([`Permit::serves`]).
    pub(crate) fn valid(&self, request: &Request<'_>, latest: Duration) -> Option<&Permit> {
        let permit = self.permit.as_ref();
        permit.filter(|permit| permit.serves(request, self.version, latest))
    }
}

/// The dependency of each record of `reads`, for the proposal of the scope of the decision.
pub(crate) fn dependencies(reads: &Reads) -> impl Iterator<Item = Dependency> + '_ {
    reads
        .iter()
        .map(|(key, version)| Dependency::at(key.clone(), version.as_ref()))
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
        }),
        Step::Read(_) => Err(Undecided::Store),
    }
}

/// The decision of `policy` for `request` in steps, and each record that it read ([`decide_all`]).
///
/// # Errors
///
/// The errors of [`decide_all`].
pub(crate) async fn decide<'p, S: Store>(
    store: &mut S,
    policy: &'p (impl Policy + ?Sized),
    request: &Request<'_>,
) -> Result<(Decision<'p>, Reads), Failure<Undecided, S::Error>> {
    let ([], mut decisions, reads) = decide_all(store, policy, slice::from_ref(request), []).await?;
    Ok((decisions.pop().expect("one request has one decision"), reads))
}

/// The decision of `policy` for each of `requests` in steps, in their order, each record that the decisions read, and the
/// records of `joined`. One read serves one step of each decision. It takes `joined` and each key of the decisions from
/// one store state, so the first read joins the read of its check, and the last read gives all the decisions from one
/// state. With no key to read, the call reads only `joined`, and nothing for no `joined`.
///
/// # Errors
///
/// [`Undecided::Bound`] before a read over the bounds. [`Failure::Store`] if a read fails.
pub(crate) async fn decide_all<'p, S: Store, const J: usize>(
    store: &mut S,
    policy: &'p (impl Policy + ?Sized),
    requests: &[Request<'_>],
    joined: [&Key; J],
) -> Result<([Option<Record>; J], Vec<Decision<'p>>, Reads), Failure<Undecided, S::Error>> {
    let mut records: Vec<(Key, Option<Record>)> = Vec::new();
    let mut joined_records = None;
    let mut steps = 0;
    loop {
        let (mut decisions, mut keys) = (Vec::with_capacity(requests.len()), Vec::new());
        for request in requests {
            match policy.step(request, Records(&records)) {
                Step::Decide(permit) => decisions.push(Decision {
                    version: policy.version(),
                    permit,
                }),
                Step::Read(named) => {
                    (named.len() <= STEP_KEYS_MAX).ok_or(Undecided::Bound)?;
                    for key in named {
                        if !keys.contains(&key) && !records.iter().any(|(read, _)| *read == key) {
                            keys.push(key);
                        }
                    }
                }
            }
        }
        if decisions.len() == requests.len() {
            let joined = match joined_records {
                Some(joined) => joined,
                None if J == 0 => core::array::from_fn(|_| None),
                None => store.read_keys(joined).await.map_err(Failure::Store)?,
            };
            let reads = records
                .into_iter()
                .map(|(key, record)| (key, record.map(|record| record.version)))
                .collect();
            return Ok((joined, decisions, reads));
        }
        let bounded = steps < STEPS_MAX && !keys.is_empty() && J + records.len() + keys.len() <= READ_KEYS_MAX;
        bounded.ok_or(Undecided::Bound)?;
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

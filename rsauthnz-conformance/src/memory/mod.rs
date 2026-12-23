//! The memory binding: the reference of the storage contract for tests and examples. Never use it as a production
//! store.
//!
//! [`Memory`] implements [`Store`] and [`Journal`] in the memory of the process. One mutex holds all its state, so
//! each primitive is one atomic step and each commit is serializable. The clones of a [`Memory`] share one binding:
//! give each concurrent caller, such as each driver of a server, its own clone.
//!
//! The binding simulates a durable store, and a restore journal in a separate failure domain. [`Subject::inject`] gives
//! a [`Fault`] of the suite to the next call of its primitive. A [`Schedule`] injects crashes at the primitives: each
//! fault, and two crashes of its own ([`Error::CrashAfterCommit`] and [`Error::DelayedCommit`]). The same faults and
//! the same calls give the same results. A crash keeps each commit of the simulated store that landed, and each entry
//! of the journal whose sync returned. A crash at a commit or an append stops only the clone that made the call: the
//! journal keeps an accepted append, and the next sync covers it. A failed sync crashes the whole binding: each clone
//! stops, and the appends after the last sync are lost. A stopped clone gives the [`Error`] of its crash until it calls
//! [`Store::start`] or [`Store::instance`].
//!
//! The binding implements [`Subject`], the controls of the conformance [suite](crate::suite), and passes each case.
//! [`Subject::restart`] is the loss of the process: the store loses all its state, and the journal keeps its synced
//! entries. The declaration states it with [`CrashLoss::Everything`]. [`Subject::snapshot`] and [`Subject::restore`]
//! copy the state of the store, whose mark record holds its low-water mark. A restore writes a fresh instance number,
//! so the store refuses each commit of an earlier start at once. [`Subject::lose`] removes entries of the journal.
//!
//! Each future of the binding is ready at its first poll. A commit whose response is lost gives an error, and a lookup
//! after the next start shows that it landed:
//!
//! ```
//! use core::pin::pin;
//! use core::task::{Context, Poll, Waker};
//! use core::time::Duration;
//!
//! use rsauthnz::cbor::Value;
//! use rsauthnz::id::{AuthorityVersion, Human, Id, Principal};
//! use rsauthnz::limits::Limits;
//! use rsauthnz::store::{Instance, Kind, Store};
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz::transition::{Audit, Change, Dependency, OperationId, Proposal};
//! use rsauthnz_conformance::memory::{Error, Memory, Schedule};
//! use rsauthnz_conformance::suite::{Fault, Subject};
//!
//! /// The output of a future of the memory binding.
//! fn ready<F: Future>(future: F) -> F::Output {
//!     match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
//!         Poll::Ready(output) => output,
//!         Poll::Pending => unreachable!("the memory binding does no I/O"),
//!     }
//! }
//!
//! let mut memory = Memory::new(Schedule::None);
//! let instance = ready(memory.start(Instance(0)))?;
//!
//! // The proposal creates a credential.
//! let audit = Audit {
//!     actor: Principal::Human(Id::<Human>::new("acme", "u-17")?),
//!     action: Id::new("acme.auth", "credential.enroll")?,
//!     time: Reading::new(Duration::from_secs(1_000), Some(Duration::from_secs(1)), ReadingSource::Caller),
//! };
//! let credential = Kind::Credential.key(b"c-4")?;
//! let mut proposal = Proposal::new(OperationId::new(b"op-1")?, audit, &Value::Null, Limits::default())?;
//! proposal.read(Dependency::Absent(credential.clone()))?;
//! proposal.change(Change::Write {
//!     key: credential,
//!     version: AuthorityVersion::new(Id::new("acme", "auth")?, &[1])?,
//!     end: None,
//!     data: Box::new(*b"the credential record"),
//! })?;
//!
//! // The commit lands, and its response is lost. The binding stops until the next start.
//! memory.inject(Fault::LostResponse);
//! assert_eq!(ready(memory.commit(&proposal, instance)), Err(Error::Crash(Fault::LostResponse)));
//! ready(memory.start(Instance(0)))?;
//! let outcome = ready(memory.outcome(&proposal.operation().id))?;
//! assert_eq!(outcome.as_ref(), Some(proposal.operation()));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use core::fmt;
use core::mem;
use core::num::NonZeroUsize;
use core::ops::{Bound, RangeBounds};
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rsauthnz::id::{AuthorityVersion, Id, Principal};
use rsauthnz::store::journal::{Append, Mark};
use rsauthnz::store::{
    self, Capacity, Commit, CrashInjection, CrashLoss, Declaration, Entry, Expiry, Import, Insert, Inserted, Installed,
    Instance, Isolation, Journal, JournalWrite, Kind, Reclaim, Record, Restore, Retention, Sequence, Size, Store,
};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Change, Dependency, Key, OperationId, Proposal};
use rscrypto::{RapidHash64, RapidSeededState};

use crate::suite::{Fault, Subject};

/// A crash that the binding injects at one primitive: a fault of the suite, or a crash that only a seeded
/// [`Schedule`] gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crash {
    Fault(Fault),
    /// [`Error::CrashAfterCommit`].
    AfterCommit,
    /// [`Error::DelayedCommit`].
    Delayed,
}

impl Crash {
    /// Each crash that a seeded schedule can give.
    const ALL: [Self; 6] = [
        Self::Fault(Fault::CrashBeforeCommit),
        Self::Fault(Fault::LostResponse),
        Self::AfterCommit,
        Self::Delayed,
        Self::Fault(Fault::CrashAfterAppend),
        Self::Fault(Fault::FailedSync),
    ];

    /// The primitive that takes the crash.
    const fn primitive(self) -> Primitive {
        match self {
            Self::Fault(Fault::CrashBeforeCommit | Fault::LostResponse) | Self::AfterCommit | Self::Delayed => {
                Primitive::Commit
            }
            Self::Fault(Fault::CrashAfterAppend) => Primitive::Append,
            Self::Fault(Fault::FailedSync) => Primitive::Sync,
        }
    }

    /// The error of each primitive after the crash.
    const fn error(self) -> Error {
        match self {
            Self::Fault(fault) => Error::Crash(fault),
            Self::AfterCommit => Error::CrashAfterCommit,
            Self::Delayed => Error::DelayedCommit,
        }
    }
}

/// A primitive that can take a fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Primitive {
    Commit,
    Append,
    Sync,
}

/// The faults that a binding injects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Schedule {
    /// No fault.
    None,
    /// Faults from this seed. Each commit, append, and sync takes a crash with a chance of one in 8, and each crash
    /// of its primitive has the same chance: each [`Fault`], [`Error::CrashAfterCommit`], and
    /// [`Error::DelayedCommit`]. The draw of a call is the RapidHash of its primitive and its number, with the seed,
    /// so a seed gives the same faults at each run.
    Seeded(u64),
}

/// A call gets a fault from a seeded schedule when its draw is a multiple of this number.
const SEEDED_ONE_IN: u8 = 8;

/// The cause of a failed primitive. Each error is a crash with an unknown outcome: call [`Store::start`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The binding is new, or it had a restart, and it did not start after it.
    Stopped,
    /// The binding exhausted its store instance numbers. It cannot fence another activation.
    Instance,
    /// The fault crashed the binding at this primitive or at an earlier one.
    Crash(Fault),
    /// A seeded schedule crashed the binding after a commit gave its result. The commit landed when its result was
    /// [`Commit::Accepted`].
    CrashAfterCommit,
    /// A seeded schedule crashed the binding while a commit was in flight. The commit arrives after the next start,
    /// with the instance number of the earlier start, so it refuses and writes nothing.
    DelayedCommit,
    /// The commit is larger than the commit bound of the binding ([`Memory::with_commit`]), so it wrote nothing.
    CommitSize,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("the memory binding did not start"),
            Self::Instance => f.write_str("the memory binding exhausted its store instances"),
            Self::Crash(fault) => write!(f, "the memory binding crashed with the fault {fault:?}"),
            Self::CrashAfterCommit => f.write_str("the memory binding crashed after a commit"),
            Self::DelayedCommit => f.write_str("the memory binding crashed with a commit in flight"),
            Self::CommitSize => f.write_str("the commit is larger than the commit bound of the memory binding"),
        }
    }
}

impl core::error::Error for Error {}

/// A snapshot of the store. The mark record of the store state holds its low-water mark. A restore gives back its
/// state, and the journal keeps its own entries.
#[derive(Clone, Debug)]
pub struct Snapshot(State);

/// The state of the simulated store. A crash keeps it, and a restart loses it. Each write and each removal of a record
/// goes through [`State::put`] and [`State::take`], which keep the index of the ends.
#[derive(Clone, Debug)]
struct State {
    /// The records, the policy, audit, outcome, and intent records included.
    records: BTreeMap<Key, Record>,
    /// The records of [`Kind::Signature`] in the order of their ends.
    ends: Ends,
}

/// One entry of [`Ends`]: the end of a record, `Duration::MAX` for no end, and its key.
type Ended = (Duration, Key);

/// The records of [`Kind::Signature`] in end order for each occupied shard and share.
/// A hash lookup gives the set and its count in O(1) on average. The first entry has the earliest end.
#[derive(Clone, Debug)]
struct Ends {
    /// The capacity whose shards the sets follow.
    capacity: Capacity,
    shards: HashMap<usize, BTreeSet<Ended>, RapidSeededState>,
    shares: HashMap<Box<[u8]>, BTreeSet<Ended>, RapidSeededState>,
}

impl Ends {
    fn new(capacity: Capacity) -> Self {
        // The map keys are shard numbers and the SHA-256 share digests of verified requests.
        let hash = RapidSeededState::new(0);
        Self {
            capacity,
            shards: HashMap::with_hasher(hash),
            shares: HashMap::with_hasher(hash),
        }
    }

    fn groups<'a>(&self, key: &'a Key) -> (usize, &'a [u8]) {
        let share = store::share(key).expect("an index key is a key of a signature");
        let shard = self.capacity.shard(key).expect("an index key is a key of a signature");
        (shard, share)
    }

    fn add(&mut self, key: &Key, end: Option<Duration>) {
        let entry = (end.unwrap_or(Duration::MAX), key.clone());
        let (shard, share) = self.groups(key);
        self.shards.entry(shard).or_default().insert(entry.clone());
        if let Some(set) = self.shares.get_mut(share) {
            set.insert(entry);
        } else {
            self.shares.insert(share.into(), BTreeSet::from([entry]));
        }
    }

    fn remove(&mut self, key: &Key, end: Option<Duration>) {
        let entry = (end.unwrap_or(Duration::MAX), key.clone());
        let (shard, share) = self.groups(key);
        let remove = |set: Option<&mut BTreeSet<Ended>>| {
            let set = set.expect("a stored signature has an end set");
            assert!(set.remove(&entry), "a stored signature has an end entry");
            set.is_empty()
        };
        if remove(self.shards.get_mut(&shard)) {
            self.shards.remove(&shard);
        }
        if remove(self.shares.get_mut(share)) {
            self.shares.remove(share);
        }
    }

    /// The shard and share sets of `key`. An absent group has an empty set.
    fn of(&self, key: &Key) -> (&BTreeSet<Ended>, &BTreeSet<Ended>) {
        static EMPTY: BTreeSet<Ended> = BTreeSet::new();
        let (shard, share) = self.groups(key);
        (
            self.shards.get(&shard).unwrap_or(&EMPTY),
            self.shares.get(share).unwrap_or(&EMPTY),
        )
    }
}

/// The retention of a new binding: it keeps each audit and outcome record with no end. [`Memory::with_retention`] sets
/// another one.
const RETENTION: Retention = Retention {
    audit: Duration::MAX,
    outcome: Duration::MAX,
};

/// The commit bound of a new binding: no bound. [`Memory::with_commit`] sets another one.
const COMMIT: Size = Size {
    items: usize::MAX,
    bytes: usize::MAX,
};

/// The capacity of the replay records of signatures of a new binding. [`Memory::with_capacity`] sets another one.
const CAPACITY: Capacity = Capacity {
    records_max: 4_096,
    share_max: 256,
    shards: NonZeroUsize::MIN,
};

impl State {
    /// An empty state whose index follows `capacity`.
    fn new(capacity: Capacity) -> Self {
        Self {
            records: BTreeMap::new(),
            ends: Ends::new(capacity),
        }
    }

    /// Builds the index again when it follows another capacity than `capacity`: a capacity that a binding set after its
    /// first records, or a snapshot of another capacity.
    fn follow(&mut self, capacity: Capacity) {
        if self.ends.capacity != capacity {
            self.ends = Ends::new(capacity);
            for (key, record) in &self.records {
                if store::share(key).is_some() {
                    self.ends.add(key, record.end);
                }
            }
        }
    }

    /// Writes `record` at `key`.
    fn put(&mut self, key: Key, record: Record) {
        if store::share(&key).is_some() {
            if let Some(old) = self.records.get(&key) {
                self.ends.remove(&key, old.end);
            }
            self.ends.add(&key, record.end);
        }
        self.records.insert(key, record);
    }

    /// Removes the record at `key`, and gives it.
    fn take(&mut self, key: &Key) -> Option<Record> {
        let record = self.records.remove(key)?;
        if store::share(key).is_some() {
            self.ends.remove(key, record.end);
        }
        Some(record)
    }

    /// The ended records that a step removes so that the new records at `written` fit the capacity: for each record of
    /// [`Kind::Signature`] that does not fit, the ended record with the earliest end where [`store::reclaim`] gives,
    /// and never a record at a key of `kept`. A record has ended when its end is before `before`. A key of another kind,
    /// and a key that a record has, need no room. `None` when one removal cannot make room.
    fn reclaims<'a>(
        &self,
        written: impl IntoIterator<Item = &'a Key>,
        kept: &[&Key],
        before: Option<Duration>,
    ) -> Option<Vec<Key>> {
        let capacity = self.ends.capacity;
        let (mut added, mut removed): (Vec<&Key>, Vec<Key>) = (Vec::new(), Vec::new());
        for key in written {
            let Some(share) = store::share(key) else {
                continue;
            };
            if self.records.contains_key(key) || added.contains(&key) {
                continue;
            }
            let shard = capacity.shard(key);
            let (in_shard, in_share) = self.ends.of(key);
            // The counts after the earlier records of the step.
            let count = |base: usize, same: &dyn Fn(&Key) -> bool| {
                let added = added.iter().filter(|other| same(other)).count();
                let removed = removed.iter().filter(|other| same(other)).count();
                base.saturating_add(added).saturating_sub(removed)
            };
            let records = count(in_shard.len(), &|other| capacity.shard(other) == shard);
            let held = count(in_share.len(), &|other| store::share(other) == Some(share));
            if let Some(at) = store::reclaim(&capacity, records, held) {
                let set = match at {
                    Reclaim::Share => in_share,
                    Reclaim::Shard => in_shard,
                };
                let (_, ended) = set
                    .iter()
                    .take_while(|(end, _)| before.is_some_and(|before| *end < before))
                    .find(|(_, other)| !removed.contains(other) && !kept.contains(&other))?;
                let same_share = store::share(ended) == Some(share);
                if !capacity.admits(records.strict_sub(1), held.strict_sub(usize::from(same_share))) {
                    return None;
                }
                removed.push(ended.clone());
            }
            added.push(key);
        }
        Some(removed)
    }

    /// Whether `dependency` holds in the current state.
    fn holds(&self, dependency: &Dependency) -> bool {
        let at = |key: &Key, version: &AuthorityVersion| {
            self.records.get(key).is_some_and(|record| record.version == *version)
        };
        match dependency {
            Dependency::Policy(version) => at(&store::policy_key(version.owner()), version),
            Dependency::Version(key, version) => at(key, version),
            Dependency::Absent(key) => !self.records.contains_key(key),
        }
    }

    /// The last key of the audit log. No instance number reaches the end of the range.
    fn last_audit(&self) -> Option<&Key> {
        let [first, end] =
            [&[][..], &[u8::MAX; 8]].map(|id| Kind::Audit.key(id).expect("a key of at most 9 bytes is valid"));
        self.records.range(first..end).next_back().map(|(key, _)| key)
    }

    /// The records whose key starts with `prefix` and comes after `after`, in key order. The keys of one prefix are one
    /// range of the key order, which starts at the prefix.
    fn range<'a>(&'a self, prefix: &'a Key, after: Option<&Key>) -> impl Iterator<Item = (&'a Key, &'a Record)> {
        let lower = match after {
            Some(after) if after >= prefix => Bound::Excluded(after.clone()),
            _ => Bound::Included(prefix.clone()),
        };
        self.records
            .range((lower, Bound::Unbounded))
            .take_while(move |(key, _)| key.as_bytes().starts_with(prefix.as_bytes()))
    }
}

/// A commit in flight: the parts of its proposal that it checks and writes.
#[derive(Debug)]
struct Request {
    id: OperationId,
    /// The audit record, whose position the step gives.
    audit: Record,
    /// The key of the outcome record.
    outcome: Key,
    dependencies: Vec<Dependency>,
    changes: Vec<Change>,
    /// The intent records and the outcome record.
    records: Vec<(Key, Record)>,
    /// The deadline of the proposal, which the clock of the binding checks when the commit applies.
    deadline: Option<Duration>,
    /// The size of the commit ([`store::commit_size`]).
    size: Size,
    /// The proposal is a commit of the driver itself, such as the reservation of an owner turn.
    driver: bool,
}

impl Request {
    /// The request of `proposal`, whose audit and outcome records end after their `retention`.
    fn new(proposal: &Proposal, retention: Retention) -> Self {
        let mut records = store::intent_records(proposal)
            .expect("an intent record has a key of at most 73 bytes and an encodable CBOR form");
        let (audit, outcome) = store::retained(proposal, retention);
        let key = outcome.0.clone();
        records.push(outcome);
        Self {
            id: proposal.operation().id.clone(),
            audit,
            outcome: key,
            dependencies: proposal.dependencies().to_vec(),
            changes: proposal.changes().to_vec(),
            records,
            deadline: proposal.deadline(),
            size: store::commit_size(proposal),
            driver: proposal.audit().actor
                == Principal::Workload(Id::new("rsauthnz", "driver").expect("the driver identifier is valid")),
        }
    }
}

/// The clock of a binding: the reading of [`Memory::set_clock`], or the clock of the host of [`Memory::with_clock`].
#[derive(Clone)]
struct Clock(Arc<dyn Fn() -> Reading + Send + Sync>);

impl fmt::Debug for Clock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Clock")
    }
}

/// The state of a binding, which its clones share.
#[derive(Debug)]
struct Binding {
    store: State,
    /// The durable entries of the journal. A crash, a restart, and a restore keep them.
    journal: BTreeMap<Sequence, Box<[u8]>>,
    /// The last durable head. Journal retention keeps this mark.
    synced: Mark,
    /// The head including entries that await sync.
    head: Mark,
    /// The appends after the last sync. A crash loses them, so the next append gets the first sequence of them.
    unsynced: Vec<Entry>,
    /// The instance number of the last start or restore. A start and a restore each write the next number, so it
    /// increases for the life of the binding, and a commit from each earlier start refuses.
    instance: Instance,
    /// Whether a handle started or joined the binding since it was new or since its last restart.
    started: bool,
    /// The number of crashes of the whole binding: a failed sync or a restart. A handle of an earlier number gives
    /// [`Error::Stopped`] until it starts or joins again.
    epoch: u64,
    /// A commit of [`Error::DelayedCommit`] and its instance number. It lands at the next start or join.
    delayed: Option<(Request, Instance)>,
    schedule: Schedule,
    /// The fault of [`Subject::inject`] for the next call of its primitive.
    injected: Option<Fault>,
    /// The fault of [`Memory::inject_application`] for the next commit of a proposal of the application.
    application: Option<Fault>,
    /// The number of calls of each primitive that can take a fault, in the order of [`Primitive`].
    calls: [u64; 3],
    /// The clock of [`Memory::set_clock`] or [`Memory::with_clock`], which each commit with a deadline reads.
    clock: Clock,
    /// The clock record of a binding with [`store::Clock::Record`] ([`Memory::with_clock_record`]), which each commit with a
    /// deadline reads in place of `clock`. A start, a restart, and a restore keep it, as the instance number.
    record: Option<Duration>,
    /// The retention of the declaration.
    retention: Retention,
    /// The capacity of the replay records of signatures of the declaration.
    capacity: Capacity,
    /// The commit bound of the declaration.
    commit: Size,
}

impl Binding {
    /// Crashes the whole binding: each handle stops until it starts or joins again, and the appends after the last
    /// sync are lost.
    fn crash_all(&mut self) {
        self.epoch = self.epoch.strict_add(1);
        self.discard_unsynced();
    }

    fn discard_unsynced(&mut self) {
        self.unsynced.clear();
        self.head = self.synced;
    }

    fn next_instance(&mut self, after: Instance) -> Result<(), Error> {
        let next = self.instance.max(after).0.checked_add(1).ok_or(Error::Instance)?;
        self.discard_unsynced();
        self.instance = Instance(next);
        Ok(())
    }

    /// Lands the delayed commit with the instance number that it carries, at a start or a join.
    fn deliver(&mut self) {
        if let Some((request, instance)) = self.delayed.take() {
            self.apply(request, instance);
        }
    }

    /// Counts a call of `primitive`, and gives the crash that [`Subject::inject`] or the schedule injects at it.
    fn crash(&mut self, primitive: Primitive) -> Option<Crash> {
        let count = &mut self.calls[primitive as usize];
        let call = *count;
        *count = call.strict_add(1);
        if let Some(fault) = self
            .injected
            .take_if(|fault| Crash::Fault(*fault).primitive() == primitive)
        {
            return Some(Crash::Fault(fault));
        }
        match self.schedule {
            Schedule::None => None,
            Schedule::Seeded(seed) => {
                let mut data = [primitive as u8; 9];
                data[1..].copy_from_slice(&call.to_le_bytes());
                let [rate, pick, ..] = RapidHash64::hash_with_seed(seed, &data).to_le_bytes();
                if rate % SEEDED_ONE_IN != 0 {
                    return None;
                }
                let mut crashes = Crash::ALL.into_iter().filter(|crash| crash.primitive() == primitive);
                let count = crashes.clone().count();
                crashes.nth(usize::from(pick) % count)
            }
        }
    }

    /// The commit of `request` with the instance number `instance`, and the crash of the handle after it, if any.
    fn commit(&mut self, request: Request, instance: Instance) -> (Result<Commit, Error>, Option<Error>) {
        let crash = match self.application.take_if(|_| !request.driver) {
            Some(fault) => {
                self.calls[Primitive::Commit as usize] = self.calls[Primitive::Commit as usize].strict_add(1);
                Some(Crash::Fault(fault))
            }
            None => self.crash(Primitive::Commit),
        };
        match crash {
            Some(crash @ Crash::Fault(Fault::CrashBeforeCommit)) => (Err(crash.error()), Some(crash.error())),
            Some(crash @ Crash::Fault(Fault::LostResponse)) => {
                self.apply(request, instance);
                (Err(crash.error()), Some(crash.error()))
            }
            Some(crash @ Crash::AfterCommit) => (Ok(self.apply(request, instance)), Some(crash.error())),
            Some(crash @ Crash::Delayed) => {
                self.delayed = Some((request, instance));
                (Err(crash.error()), Some(crash.error()))
            }
            // A commit takes only the crashes of a commit.
            Some(Crash::Fault(Fault::CrashAfterAppend | Fault::FailedSync)) | None => {
                (Ok(self.apply(request, instance)), None)
            }
        }
    }

    /// The conditional atomic commit of `request` with the instance number `instance`.
    fn apply(&mut self, request: Request, instance: Instance) -> Commit {
        // The clock of the step, which the commit compares after its dependencies.
        let now = self.now();
        let state = &mut self.store;
        if instance != self.instance {
            return Commit::Superseded;
        }
        if let Some(operation) = state
            .records
            .get(&request.outcome)
            .and_then(|record| store::outcome_of(&request.id, record))
        {
            return Commit::Recorded(operation);
        }
        if !request.dependencies.iter().all(|dependency| state.holds(dependency)) {
            return Commit::Conflict;
        }
        if now.expires(request.deadline) {
            return Commit::Expired;
        }
        let kept: Vec<&Key> = request
            .changes
            .iter()
            .map(|change| match change {
                Change::Write { key, .. } | Change::End(key) => key,
            })
            .collect();
        let written = request.changes.iter().filter_map(|change| match change {
            Change::Write { key, .. } => Some(key),
            Change::End(_) => None,
        });
        let Some(reclaimed) = state.reclaims(written, &kept, now.ended()) else {
            return Commit::Full;
        };
        for key in &reclaimed {
            state.take(key);
        }
        for change in request.changes {
            match change {
                Change::Write {
                    key,
                    version,
                    end,
                    data,
                } => state.put(key, Record { version, end, data }),
                Change::End(key) => {
                    state.take(&key);
                }
            }
        }
        let position = store::audit_key(state.last_audit(), instance, &request.id);
        state.put(position, request.audit);
        for (key, record) in request.records {
            state.put(key, record);
        }
        Commit::Accepted
    }

    /// The clock of one atomic step: the clock record, or one reading of the clock.
    fn now(&self) -> Now {
        match self.record {
            Some(record) => Now::Record(record),
            None => Now::Reading((self.clock.0)()),
        }
    }

    /// The atomic replay insert of `insert` ([`Store::insert_replay`]).
    fn insert(&mut self, insert: &Insert) -> Inserted {
        let now = self.now();
        let state = &mut self.store;
        if !insert.admits(state.records.get(&store::floor_key()), self.instance) {
            return Inserted::Floor;
        }
        if state.records.contains_key(insert.key()) {
            return Inserted::Present;
        }
        let Some(reclaimed) = state.reclaims([insert.key()], &[], now.ended()) else {
            return Inserted::Full;
        };
        if now.expires(Some(insert.deadline())) {
            return Inserted::Expired;
        }
        for key in &reclaimed {
            state.take(key);
        }
        state.put(insert.key().clone(), insert.record());
        Inserted::Accepted
    }
}

/// The clock of one atomic step of a binding.
#[derive(Clone, Copy, Debug)]
enum Now {
    /// The clock record of a binding with [`store::Clock::Record`].
    Record(Duration),
    /// One reading of the clock of a binding with [`store::Clock::Step`].
    Reading(Reading),
}

impl Now {
    /// Whether a commit or an insert with `deadline` refuses at this clock.
    fn expires(self, deadline: Option<Duration>) -> bool {
        match self {
            Self::Record(record) => deadline.is_some_and(|deadline| record >= deadline),
            Self::Reading(now) => store::expired(deadline, now),
        }
    }

    /// The time before which a record has ended at this clock ([`store::reclaim`]): the clock record, or the earliest
    /// time of the reading. A reading with no bound ends no record.
    fn ended(self) -> Option<Duration> {
        match self {
            Self::Record(record) => Some(record),
            Self::Reading(now) => now.earliest().ok(),
        }
    }
}

/// The clock that gives `now` at each reading.
fn fixed(now: Reading) -> Clock {
    Clock(Arc::new(move || now))
}

/// A handle of one memory binding. Its clones share the binding. Each handle is one connection: a crash at a
/// primitive of a handle stops that handle, and the other handles serve. A failed sync and a restart crash the whole
/// binding, so each handle stops.
#[derive(Clone, Debug)]
pub struct Memory {
    binding: Arc<Mutex<Binding>>,
    /// The crash of this handle, until it starts or joins again.
    crashed: Option<Error>,
    /// The crash number of the binding at the last start or join of this handle.
    epoch: u64,
}

impl Memory {
    /// Makes a binding with an empty store and an empty journal, which injects the faults of `schedule`. It serves
    /// after its first start.
    #[must_use]
    pub fn new(schedule: Schedule) -> Self {
        let binding = Arc::new(Mutex::new(Binding {
            store: State::new(CAPACITY),
            journal: BTreeMap::new(),
            synced: Mark::EMPTY,
            head: Mark::EMPTY,
            unsynced: Vec::new(),
            instance: Instance(0),
            started: false,
            epoch: 0,
            delayed: None,
            schedule,
            injected: None,
            application: None,
            calls: [0; 3],
            clock: fixed(Reading::new(
                Duration::ZERO,
                Some(Duration::ZERO),
                ReadingSource::Caller,
            )),
            retention: RETENTION,
            capacity: CAPACITY,
            commit: COMMIT,
            record: None,
        }));
        Self {
            binding,
            crashed: None,
            epoch: 0,
        }
    }

    /// The binding with `retention`: each audit and outcome record of a later commit ends its retention after the audit
    /// time of its proposal, and an expiry pass after that end removes it. A new binding keeps each one with no end.
    /// Set the retention before the first commit, so that the declaration holds for each record.
    #[must_use]
    pub fn with_retention(self, retention: Retention) -> Self {
        self.lock().retention = retention;
        self
    }

    /// Sets the capacity of signature replay records and indexes existing records under the new limits.
    /// A new record must fit both limits after at most one removal.
    #[must_use]
    pub fn with_capacity(self, capacity: Capacity) -> Self {
        let mut binding = self.lock();
        binding.capacity = capacity;
        binding.store.follow(capacity);
        drop(binding);
        self
    }

    /// The binding whose atomic commit holds at most `commit`, in the size of [`store::commit_size`], as the commit of a
    /// store with a finite transaction does. A larger commit fails with [`Error::CommitSize`] and writes nothing. A new
    /// binding has no bound.
    #[must_use]
    pub fn with_commit(self, commit: Size) -> Self {
        self.lock().commit = commit;
        self
    }

    /// Gives `fault`, a fault of a commit, to the next commit of a proposal of the application: not to a commit of the
    /// driver itself, such as the reservation of an owner turn before an anchor change.
    ///
    /// # Panics
    ///
    /// If `fault` is not a fault of a commit.
    pub fn inject_application(&self, fault: Fault) {
        assert!(
            matches!(fault, Fault::CrashBeforeCommit | Fault::LostResponse),
            "a fault of a commit"
        );
        self.lock().application = Some(fault);
    }

    /// The binding with a clock record ([`store::Clock::Record`]), as a store that reads no clock in a conditional write keeps
    /// one: each commit and replay insert with a deadline refuses when the record is at or after its deadline. Only
    /// [`Store::raise_clock`] and [`Memory::set_clock`] change it. A new record is at the start of the Unix epoch.
    #[must_use]
    pub fn with_clock_record(self) -> Self {
        self.lock().record = Some(Duration::ZERO);
        self
    }

    /// Sets the reading of the clock of the binding, which each commit with a deadline reads: the controlled clock of a
    /// test. The first reading is the start of the Unix epoch, before each deadline of a test at a fixed time. A binding
    /// with a clock record sets the record to the latest time of `now`, or past each deadline for a reading with no
    /// bound, also when that lowers it.
    pub fn set_clock(&self, now: Reading) {
        let mut binding = self.lock();
        match &mut binding.record {
            Some(record) => *record = now.latest().unwrap_or(Duration::MAX),
            None => binding.clock = fixed(now),
        }
    }

    /// The binding whose clock is `clock`, the clock of the host, such as a reading of the system clock with its bound.
    /// Each commit with a deadline reads it in its atomic step.
    #[must_use]
    pub fn with_clock(self, clock: Arc<dyn Fn() -> Reading + Send + Sync>) -> Self {
        self.lock().clock = Clock(clock);
        self
    }

    /// The shared state. No step of the binding panics while it holds the lock, so a poisoned lock holds a
    /// consistent state.
    fn lock(&self) -> MutexGuard<'_, Binding> {
        self.binding.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The shared state of a handle that serves, or the error of its crash.
    fn serving(&self) -> Result<MutexGuard<'_, Binding>, Error> {
        let binding = self.lock();
        match self.crashed {
            Some(error) => Err(error),
            None if !binding.started || binding.epoch != self.epoch => Err(Error::Stopped),
            None => Ok(binding),
        }
    }

    /// The commit of `request` with the instance number `instance`. A crash at it stops this handle.
    fn request(&mut self, request: Request, instance: Instance) -> Result<Commit, Error> {
        let mut binding = self.serving()?;
        let bound = binding.commit;
        (request.size.items <= bound.items && request.size.bytes <= bound.bytes).ok_or(Error::CommitSize)?;
        let (commit, crash) = binding.commit(request, instance);
        drop(binding);
        if crash.is_some() {
            self.crashed = crash;
        }
        commit
    }

    /// Serves this handle again after a crash: a start or a join.
    fn join(&mut self, binding: &mut Binding) {
        binding.started = true;
        self.crashed = None;
        self.epoch = binding.epoch;
        binding.deliver();
    }
}

impl Subject for Memory {
    type Snapshot = Snapshot;

    fn inject(&self, fault: Fault) {
        self.lock().injected = Some(fault);
    }

    /// The loss of the process: the store loses all its state, and the journal keeps its durable entries. The appends
    /// after the last sync are lost.
    fn restart(&self) {
        let mut binding = self.lock();
        binding.crash_all();
        binding.started = false;
        binding.store = State::new(binding.capacity);
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot(self.lock().store.clone())
    }

    /// Installs `snapshot` and the next instance under one lock. The store takes commits
    /// at once, and refuses each commit of an earlier start. The journal keeps its entries, and the appends after the
    /// last sync are lost.
    fn restore(&self, snapshot: &Snapshot) {
        let mut binding = self.lock();
        if binding.next_instance(Instance(0)).is_ok() {
            binding.store = snapshot.0.clone();
            let capacity = binding.capacity;
            binding.store.follow(capacity);
        }
    }

    fn lose(&self, sequences: impl RangeBounds<Sequence>) {
        self.lock().journal.retain(|sequence, _| !sequences.contains(sequence));
    }

    fn set_clock(&self, now: Reading) {
        Self::set_clock(self, now);
    }
}

impl Store for Memory {
    type Error = Error;

    fn declaration(&self) -> Declaration {
        let binding = self.lock();
        Declaration {
            isolation: Isolation::Serializable,
            crash_loss: CrashLoss::Everything,
            retention: binding.retention,
            crash_injection: CrashInjection::Supported,
            clock: if binding.record.is_some() {
                store::Clock::Record
            } else {
                store::Clock::Step
            },
            restore: Restore::Journal {
                location: "the memory of the process".into(),
                failure_domain: "a simulated domain apart from the store and from its snapshots".into(),
            },
            key_bytes_max: Key::BYTES_MAX,
            signatures: binding.capacity,
            record_bytes_max: usize::MAX,
            commit_items_max: binding.commit.items,
            commit_bytes_max: binding.commit.bytes,
        }
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, Error> {
        let binding = Arc::clone(&self.binding);
        let mut binding = binding.lock().unwrap_or_else(PoisonError::into_inner);
        binding.next_instance(after)?;
        // A delayed commit lands now, with the instance number of an earlier start, so it refuses.
        self.join(&mut binding);
        Ok(binding.instance)
    }

    async fn instance(&mut self) -> Result<Instance, Error> {
        let binding = Arc::clone(&self.binding);
        let mut binding = binding.lock().unwrap_or_else(PoisonError::into_inner);
        // A delayed commit lands now, in the instance that it carries.
        self.join(&mut binding);
        Ok(binding.instance)
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, Error> {
        let binding = self.serving()?;
        Ok(binding.store.records.get(key).cloned())
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], Error> {
        let binding = self.serving()?;
        Ok(keys.map(|key| binding.store.records.get(key).cloned()))
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, Error> {
        let retention = self.serving()?.retention;
        self.request(Request::new(proposal, retention), instance)
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, Error> {
        let mut binding = self.serving()?;
        Ok(binding.insert(insert))
    }

    /// The lock runs one step at a time, so no commit is in flight.
    async fn settle(&mut self, _: Option<&Key>) -> Result<Option<Key>, Error> {
        Ok(self.serving()?.store.last_audit().cloned())
    }

    async fn raise_clock(&mut self, latest: Duration) -> Result<store::Raise, Error> {
        let mut binding = self.serving()?;
        if let Some(record) = &mut binding.record {
            *record = (*record).max(latest);
        }
        Ok(store::Raise::Done)
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, Error> {
        let binding = self.serving()?;
        if kind == Kind::Signature {
            // The index gives the ended records of each shard first, with no read of a live one.
            let shards = binding.store.ends.shards.values();
            let ended = shards.flat_map(|set| set.iter().take_while(|(end, _)| *end < before));
            return Ok(ended.map(|(_, key)| key.clone()).take(limit.get()).collect());
        }
        let prefix = kind.key(&[]).expect("a key of one byte is valid");
        Ok(binding
            .store
            .range(&prefix, None)
            .filter(|(_, record)| record.end.is_some_and(|end| end < before))
            .map(|(key, _)| key.clone())
            .take(limit.get())
            .collect())
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, Error> {
        let mut binding = self.serving()?;
        if instance != binding.instance {
            return Ok(Expiry::Superseded);
        }
        let state = &mut binding.store;
        let mut removed: usize = 0;
        for key in keys {
            if state
                .records
                .get(key)
                .is_some_and(|record| record.end.is_some_and(|end| end < before))
            {
                state.take(key);
                removed = removed.strict_add(1);
            }
        }
        Ok(Expiry::Removed(removed))
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, Error> {
        let binding = self.serving()?;
        Ok(binding
            .store
            .range(prefix, after)
            .take(limit.get())
            .map(|(key, record)| (key.clone(), record.clone()))
            .collect())
    }
}

/// The writes of an import, under the one lock, into a binding that no start opened.
impl Import for Memory {
    async fn install(&mut self, records: &[(Key, Record)]) -> Result<Installed, Error> {
        let mut binding = self.lock();
        if binding.instance != Instance(0) {
            return Ok(Installed::Open);
        }
        if records.iter().any(|(key, _)| binding.store.records.contains_key(key)) {
            return Ok(Installed::Occupied);
        }
        for (key, record) in records {
            binding.store.put(key.clone(), record.clone());
        }
        Ok(Installed::Accepted)
    }

    async fn install_journal(&mut self, after: Mark, entries: &[Entry]) -> Result<Installed, Error> {
        let mut binding = self.lock();
        if binding.instance != Instance(0) {
            return Ok(Installed::Open);
        }
        // A journal with no entry takes the low-water mark of the stream as its head.
        if !binding.journal.is_empty() && binding.head != after {
            return Ok(Installed::Occupied);
        }
        let mut head = after;
        for entry in entries {
            binding.journal.insert(entry.sequence, entry.data.clone());
            head = Mark::of(entry.sequence, &entry.data);
        }
        binding.head = head;
        binding.synced = head;
        Ok(Installed::Accepted)
    }
}

impl Journal for Memory {
    type Error = Error;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, Error> {
        let mut binding = self.serving()?;
        if binding.instance != instance || binding.head != append.after() {
            return Ok(JournalWrite::Conflict);
        }
        binding.unsynced.push(append.entry().clone());
        binding.head = append.head();
        // The journal keeps the accepted append. The handle crashes after it, and the next sync covers the append.
        let crash = binding.crash(Primitive::Append);
        drop(binding);
        if let Some(crash) = crash {
            self.crashed = Some(crash.error());
        }
        Ok(JournalWrite::Accepted)
    }

    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, Error> {
        let mut binding = self.serving()?;
        if binding.instance != instance {
            return Ok(JournalWrite::Conflict);
        }
        if let Some(crash) = binding.crash(Primitive::Sync) {
            // The journal failed, so each handle stops, and the appends after the last sync are lost.
            binding.crash_all();
            drop(binding);
            self.crashed = Some(crash.error());
            return Err(crash.error());
        }
        let entries = mem::take(&mut binding.unsynced);
        binding.synced = binding.head;
        binding
            .journal
            .extend(entries.into_iter().map(|entry| (entry.sequence, entry.data)));
        Ok(JournalWrite::Accepted)
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, Error> {
        let binding = self.serving()?;
        Ok(binding
            .journal
            .range((Bound::Excluded(after), Bound::Unbounded))
            .take(limit.get())
            .map(|(&sequence, data)| Entry {
                sequence,
                data: data.clone(),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests;

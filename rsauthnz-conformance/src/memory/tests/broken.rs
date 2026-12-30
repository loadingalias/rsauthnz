//! The conformance suite on the memory binding, on a form of it that measures each record of a commit, and on its
//! deliberately broken forms.
//!
//! Each broken binding is the memory binding with one defect in one primitive. It is in the test tree of the memory
//! binding, so that a defect changes the private state of the binding, and no production code holds it.

use core::mem;
use core::num::NonZeroUsize;
use core::ops::{Bound, RangeBounds};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rsauthnz::limits::Limits;
use rsauthnz::store::journal::{Append, Mark};
use rsauthnz::store::{self, driver};
use rsauthnz::store::{
    Capacity, Commit, CrashLoss, Declaration, Entry, Expiry, Insert, Inserted, Instance, Journal, JournalWrite, Kind,
    Reclaim, Record, Restore, Sequence, Size, Store,
};
use rsauthnz::time::Reading;
use rsauthnz::transition::{Change, Dependency, Key, Proposal};

use super::super::{Error, Fault, Memory, RETENTION, Request, Schedule, Snapshot};
use super::ready;
use crate::suite::{self, Case, Report, Subject};

/// A capacity of 4,096 records in four shards of 1,024, and 256 records of one agent key.
const SHARDED: Capacity = Capacity {
    records_max: 4_096,
    share_max: 256,
    shards: NonZeroUsize::new(4).expect("four is not zero"),
};

/// A defect of a broken binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Defect {
    /// The commit does not check its dependencies: only the reads of the caller checked them.
    NoAtomicCheck,
    /// A read of an outcome record gives none.
    LostOutcomes,
    /// The commit checks each version and policy, but an absence only of a key that it writes, as snapshot isolation
    /// checks only its writes.
    WriteSkew,
    /// The commit checks each version and policy, but no absence, so it has no uniqueness condition: a write of a key
    /// that another commit created replaces that record.
    NoAbsence,
    /// The journal is in the failure domain of the snapshots, so a restore also restores the journal of the snapshot.
    NoJournal,
    /// A sync that fails retries, and the retry reports success.
    RetriedSync,
    /// The commit does not compare the store instance number.
    NoInstanceCheck,
    /// The commit compares a copy of the instance number in the store, and a restore gives back the copy of the
    /// snapshot. The counter keeps its number, so the next start writes a new one.
    RestoredInstance,
    /// The audit records end at the audit time, with no retention.
    NoRetention,
    /// A range read has no end at its prefix: it also gives the records of the keys after the prefix.
    OpenRange,
    /// The commit reads no clock, so it writes a proposal after its deadline.
    NoDeadline,
    /// The replay insert reads no clock, so a late insert writes the record of a signature again after expiry removed
    /// it.
    NoInsertClock,
    /// The binding counts the capacity but no share, so one agent key fills the store.
    NoShare,
    /// A join installs a new instance, as a start does, so it fences each peer of the open instance.
    JoinStarts,
    /// A removal deletes each candidate that it gets, with no check of its current end, so it removes a record that a
    /// commit extended after its selection.
    UncheckedRemove,
    /// The binding declares one record more in a commit than its commit holds.
    SmallCommit,
    /// A binding with a clock record ignores each raise of it, so a commit lands after its deadline.
    IgnoredRaise,
    /// A binding with a count in four shards compares each record of the store with the bound of one shard, so an
    /// insert refuses while its shard has room.
    GlobalCount,
    /// A full share or shard evicts its record with the earliest end, also a live one, to make room, so a captured
    /// request repeats after the eviction.
    Evicting,
    /// A full share or shard never removes an ended record, so an agent waits for an expiry pass.
    NoReclaim,
    /// The commit step does not read the last key of the audit log, so each record takes the first number of its
    /// instance.
    NoAuditOrder,
    /// A start ignores the instance number of its source, so the source can have later positions in the audit log.
    IgnoredSource,
    /// The commit writes a record only at a later version than the record has, so an upgrade changes no record.
    LaterOnly,
    /// A range read of a whole kind gives the records of one published prefix, as a store that partitions its keys by
    /// that prefix reads one partition.
    OnePartition,
}

impl Defect {
    const ALL: [Self; 24] = [
        Self::NoAtomicCheck,
        Self::LostOutcomes,
        Self::WriteSkew,
        Self::NoAbsence,
        Self::NoJournal,
        Self::RetriedSync,
        Self::NoInstanceCheck,
        Self::RestoredInstance,
        Self::NoRetention,
        Self::OpenRange,
        Self::NoDeadline,
        Self::NoInsertClock,
        Self::NoShare,
        Self::JoinStarts,
        Self::UncheckedRemove,
        Self::SmallCommit,
        Self::IgnoredRaise,
        Self::GlobalCount,
        Self::Evicting,
        Self::NoReclaim,
        Self::NoAuditOrder,
        Self::IgnoredSource,
        Self::LaterOnly,
        Self::OnePartition,
    ];

    /// The cases that name the defect. A commit with no atomic check is a check-then-write path, so two concurrent
    /// uses of one bootstrap value both commit.
    const fn cases(self) -> &'static [Case] {
        match self {
            Self::NoAtomicCheck => &[Case::ConcurrentConsumption, Case::Bootstrap],
            Self::LostOutcomes => &[Case::LostResponse],
            Self::WriteSkew => &[Case::AbsenceRace],
            Self::NoAbsence => &[Case::ProviderLink],
            Self::NoJournal => &[Case::RestoreJournal],
            Self::RetriedSync => &[Case::FailedSync],
            Self::NoInstanceCheck | Self::RestoredInstance => &[Case::Fencing],
            Self::NoRetention => &[Case::Retention],
            Self::OpenRange | Self::OnePartition => &[Case::Range],
            Self::LaterOnly => &[Case::Commit],
            Self::NoDeadline => &[Case::Deadline],
            Self::NoInsertClock => &[Case::ReplayInsert],
            Self::NoShare => &[Case::ReplayCapacity],
            Self::JoinStarts => &[Case::Fencing, Case::Servers],
            Self::UncheckedRemove => &[Case::Expiry],
            Self::SmallCommit => &[Case::CommitSize],
            Self::IgnoredRaise => &[Case::Clock],
            Self::GlobalCount => &[Case::ReplayCapacity],
            Self::Evicting | Self::NoReclaim => &[Case::ReplayReclaim],
            Self::NoAuditOrder | Self::IgnoredSource => &[Case::AuditLog],
        }
    }
}

/// The memory binding with `defect`.
#[derive(Clone, Debug)]
struct Broken {
    memory: Memory,
    defect: Defect,
    /// The counter of [`Defect::RestoredInstance`] between a restore and the next start, while the instance number of
    /// the memory binding is the restored copy.
    counter: Arc<Mutex<Option<Instance>>>,
}

impl Broken {
    fn new(defect: Defect) -> Self {
        let memory = Memory::new(Schedule::None);
        let memory = match defect {
            // One share can hold each record of the capacity, and the declaration states the share of a new binding.
            Defect::NoShare => {
                let records_max = memory.declaration().signatures.records_max;
                memory.with_capacity(Capacity {
                    records_max,
                    share_max: records_max,
                    shards: NonZeroUsize::MIN,
                })
            }
            Defect::IgnoredRaise => memory.with_clock_record(),
            Defect::GlobalCount => memory.with_capacity(SHARDED),
            Defect::SmallCommit => {
                let items = driver::commit_items_min(Limits::default(), &memory.declaration());
                memory.with_commit(Size {
                    items: items - 1,
                    bytes: usize::MAX,
                })
            }
            _ => memory,
        };
        Self {
            memory,
            defect,
            counter: Arc::default(),
        }
    }
}

impl Store for Broken {
    type Error = Error;

    fn declaration(&self) -> Declaration {
        let mut declaration = self.memory.declaration();
        match self.defect {
            Defect::NoShare => declaration.signatures = Memory::new(Schedule::None).declaration().signatures,
            Defect::SmallCommit => declaration.commit_items_max = declaration.commit_items_max.strict_add(1),
            // With a journal, the driver refuses the second use of a bootstrap value before the commit.
            Defect::NoAtomicCheck => declaration.restore = Restore::Unsupported,
            Defect::LaterOnly => declaration.crash_loss = CrashLoss::Unsynced,
            _ => {}
        }
        declaration
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, Error> {
        let counter = self.counter.lock().unwrap().take();
        if let Some(counter) = counter {
            self.memory.lock().instance = counter;
        }
        let ignored = self.defect == Defect::IgnoredSource;
        self.memory.start(if ignored { Instance(0) } else { after }).await
    }

    async fn instance(&mut self) -> Result<Instance, Error> {
        if self.defect == Defect::JoinStarts {
            return self.memory.start(Instance(0)).await;
        }
        self.memory.instance().await
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, Error> {
        if self.defect == Defect::LostOutcomes && Kind::of(key) == Some(Kind::Outcome) {
            return Ok(None);
        }
        Store::read(&mut self.memory, key).await
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], Error> {
        let mut pair = self.memory.read_keys(keys).await?;
        if self.defect == Defect::LostOutcomes {
            for (key, record) in keys.into_iter().zip(&mut pair) {
                if Kind::of(key) == Some(Kind::Outcome) {
                    *record = None;
                }
            }
        }
        Ok(pair)
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, Error> {
        let mut request = Request::new(proposal, RETENTION);
        match self.defect {
            Defect::NoAtomicCheck => request.dependencies.clear(),
            Defect::WriteSkew => {
                let written: Vec<Key> = request
                    .changes
                    .iter()
                    .map(|change| match change {
                        Change::Write { key, .. } | Change::End(key) => key.clone(),
                    })
                    .collect();
                request
                    .dependencies
                    .retain(|dependency| !matches!(dependency, Dependency::Absent(key) if !written.contains(key)));
            }
            Defect::NoAbsence => request
                .dependencies
                .retain(|dependency| !matches!(dependency, Dependency::Absent(_))),
            Defect::NoInstanceCheck => {
                let current = self.memory.lock().instance;
                return self.memory.request(request, current);
            }
            Defect::NoDeadline => request.deadline = None,
            Defect::LaterOnly => {
                let reads = request.dependencies.clone();
                request.changes.retain(|change| match change {
                    Change::Write { key, version, .. } => {
                        !reads.contains(&Dependency::Version(key.clone(), version.clone()))
                    }
                    Change::End(_) => true,
                });
            }
            Defect::NoRetention => request.audit.end = Some(proposal.audit().time.estimate()),
            Defect::NoAuditOrder => {
                let commit = self.memory.request(request, instance)?;
                let state = &mut self.memory.lock().store;
                let last = state.last_audit().filter(|_| commit == Commit::Accepted).cloned();
                if let Some(record) = last.and_then(|last| state.take(&last)) {
                    state.put(store::audit_key(None, instance, &proposal.operation().id), record);
                }
                return Ok(commit);
            }
            Defect::LostOutcomes
            | Defect::NoJournal
            | Defect::RetriedSync
            | Defect::RestoredInstance
            | Defect::OpenRange
            | Defect::NoInsertClock
            | Defect::NoShare
            | Defect::JoinStarts
            | Defect::UncheckedRemove
            | Defect::SmallCommit
            | Defect::IgnoredRaise
            | Defect::GlobalCount
            | Defect::Evicting
            | Defect::NoReclaim
            | Defect::IgnoredSource
            | Defect::OnePartition => {
                return self.memory.commit(proposal, instance).await;
            }
        }
        self.memory.request(request, instance)
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, Error> {
        if self.defect == Defect::GlobalCount {
            let binding = self.memory.serving()?;
            let records = &binding.store.records;
            let start = Kind::Signature.key(&[]).expect("a key of one byte is valid");
            let total = records
                .range(start..)
                .take_while(|(key, _)| Kind::of(key) == Some(Kind::Signature))
                .count();
            let full = !records.contains_key(insert.key()) && total >= SHARDED.shard_max();
            drop(binding);
            if full {
                return Ok(Inserted::Full);
            }
        }
        if matches!(self.defect, Defect::Evicting | Defect::NoReclaim) {
            let mut binding = self.memory.serving()?;
            let state = &mut binding.store;
            let capacity = state.ends.capacity;
            let (in_shard, in_share) = state.ends.of(insert.key());
            let reclaim = store::reclaim(&capacity, in_shard.len(), in_share.len());
            let full = !state.records.contains_key(insert.key()) && reclaim.is_some();
            let first = match reclaim {
                Some(Reclaim::Share) => in_share.first(),
                Some(Reclaim::Shard) => in_shard.first(),
                None => None,
            };
            let evicted = first.map(|(_, key)| key.clone());
            match (self.defect, evicted) {
                (Defect::NoReclaim, _) if full => return Ok(Inserted::Full),
                (Defect::Evicting, Some(key)) if full => {
                    state.take(&key);
                }
                _ => {}
            }
        }
        if self.defect != Defect::NoInsertClock {
            return self.memory.insert_replay(insert).await;
        }
        // The same insert with no deadline: the key of a signature is its kind, the share, and the nonce.
        let (share, nonce) = insert.key().as_bytes()[1..].split_at(32);
        let end = insert.record().end.unwrap_or(Duration::MAX);
        let timeless = Insert::new(
            share.try_into().unwrap(),
            nonce.try_into().unwrap(),
            end,
            Duration::MAX,
            insert.origin(),
        );
        self.memory.insert_replay(&timeless).await
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, Error> {
        self.memory.candidates(kind, before, limit).await
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, Error> {
        if self.defect != Defect::UncheckedRemove {
            return self.memory.remove(keys, before, instance).await;
        }
        let mut binding = self.memory.serving()?;
        if instance != binding.instance {
            return Ok(Expiry::Superseded);
        }
        let removed = keys.iter().filter(|key| binding.store.take(key).is_some()).count();
        Ok(Expiry::Removed(removed))
    }

    async fn settle(&mut self, after: Option<&Key>) -> Result<Option<Key>, Error> {
        self.memory.settle(after).await
    }

    async fn raise_clock(&mut self, latest: Duration) -> Result<store::Raise, Error> {
        if self.defect == Defect::IgnoredRaise {
            return Ok(store::Raise::Done);
        }
        self.memory.raise_clock(latest).await
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, Error> {
        if self.defect != Defect::OpenRange {
            let mut page = self.memory.range(prefix, after, limit).await?;
            if self.defect == Defect::OnePartition {
                let partition = |key: &Key| {
                    let bytes = Kind::of(key).and_then(|kind| kind.prefix_bytes());
                    key.as_bytes().get(..bytes.unwrap_or(0)).map(<[u8]>::to_vec)
                };
                let first = page.first().map(|(key, _)| partition(key));
                page.retain(|(key, _)| Some(partition(key)) == first);
            }
            return Ok(page);
        }
        let lower = match after {
            Some(after) if after >= prefix => Bound::Excluded(after.clone()),
            _ => Bound::Included(prefix.clone()),
        };
        let binding = self.memory.serving()?;
        Ok(binding
            .store
            .records
            .range((lower, Bound::Unbounded))
            .take(limit.get())
            .map(|(key, record)| (key.clone(), record.clone()))
            .collect())
    }
}

impl Journal for Broken {
    type Error = Error;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, Error> {
        self.memory.append(append, instance).await
    }

    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, Error> {
        let synced = self.memory.sync(instance).await;
        if self.defect == Defect::RetriedSync && synced == Err(Error::Crash(Fault::FailedSync)) {
            // The retry: the binding serves again, and the appends that the failure dropped stay lost.
            let epoch = self.memory.lock().epoch;
            self.memory.crashed = None;
            self.memory.epoch = epoch;
            return self.memory.sync(instance).await;
        }
        synced
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, Error> {
        Journal::read(&mut self.memory, after, limit).await
    }
}

impl Subject for Broken {
    /// The snapshot of the store, the durable journal with its last sequence, and the instance number at the snapshot.
    type Snapshot = (Snapshot, BTreeMap<Sequence, Box<[u8]>>, Mark, Instance);

    fn inject(&self, fault: Fault) {
        self.memory.inject(fault);
    }

    fn restart(&self) {
        self.memory.restart();
    }

    fn snapshot(&self) -> Self::Snapshot {
        let binding = self.memory.lock();
        (
            Snapshot(binding.store.clone()),
            binding.journal.clone(),
            binding.synced,
            binding.instance,
        )
    }

    fn restore(&self, (snapshot, journal, synced, instance): &Self::Snapshot) {
        self.memory.restore(snapshot);
        let mut binding = self.memory.lock();
        match self.defect {
            Defect::NoJournal => {
                binding.journal = journal.clone();
                binding.synced = *synced;
                binding.head = *synced;
            }
            Defect::RestoredInstance => {
                let counter = mem::replace(&mut binding.instance, *instance);
                *self.counter.lock().unwrap() = Some(counter);
            }
            _ => {}
        }
    }

    fn lose(&self, sequences: impl RangeBounds<Sequence>) {
        self.memory.lose(sequences);
    }

    fn set_clock(&self, now: Reading) {
        self.memory.set_clock(now);
    }
}

/// The memory binding, which keeps the length of the longest record that a commit gives it, and the most records of
/// one commit ([`store::commit_size`]).
#[derive(Clone, Debug)]
struct Measured {
    memory: Memory,
    longest: Arc<AtomicUsize>,
    items: Arc<AtomicUsize>,
}

impl Store for Measured {
    type Error = Error;

    fn declaration(&self) -> Declaration {
        self.memory.declaration()
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, Error> {
        self.memory.start(after).await
    }

    async fn instance(&mut self) -> Result<Instance, Error> {
        self.memory.instance().await
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, Error> {
        Store::read(&mut self.memory, key).await
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], Error> {
        self.memory.read_keys(keys).await
    }

    /// Measures each record that the commit stores: the record form of each write, and each intent, audit, and
    /// outcome record.
    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, Error> {
        let request = Request::new(proposal, RETENTION);
        let writes = request.changes.iter().filter_map(|change| match change {
            Change::Write { data, .. } => Some(data.len()),
            Change::End(_) => None,
        });
        let records = request.records.iter().map(|(_, record)| record);
        let records = records.chain([&request.audit]).map(|record| record.data.len());
        let longest = writes.chain(records).max().unwrap_or(0);
        self.longest.fetch_max(longest, Ordering::Relaxed);
        self.items
            .fetch_max(store::commit_size(proposal).items, Ordering::Relaxed);
        self.memory.commit(proposal, instance).await
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, Error> {
        self.memory.insert_replay(insert).await
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, Error> {
        self.memory.candidates(kind, before, limit).await
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, Error> {
        self.memory.remove(keys, before, instance).await
    }

    async fn settle(&mut self, after: Option<&Key>) -> Result<Option<Key>, Error> {
        self.memory.settle(after).await
    }

    async fn raise_clock(&mut self, latest: Duration) -> Result<store::Raise, Error> {
        self.memory.raise_clock(latest).await
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, Error> {
        self.memory.range(prefix, after, limit).await
    }
}

impl Journal for Measured {
    type Error = Error;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, Error> {
        self.memory.append(append, instance).await
    }

    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, Error> {
        self.memory.sync(instance).await
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, Error> {
        Journal::read(&mut self.memory, after, limit).await
    }
}

impl Subject for Measured {
    type Snapshot = Snapshot;

    fn inject(&self, fault: Fault) {
        self.memory.inject(fault);
    }

    fn restart(&self) {
        self.memory.restart();
    }

    fn snapshot(&self) -> Snapshot {
        self.memory.snapshot()
    }

    fn restore(&self, snapshot: &Snapshot) {
        self.memory.restore(snapshot);
    }

    fn lose(&self, sequences: impl RangeBounds<Sequence>) {
        self.memory.lose(sequences);
    }

    fn set_clock(&self, now: Reading) {
        self.memory.set_clock(now);
    }
}

/// The driver refuses a binding whose record bound is below its own records ([`driver::record_bytes_min`]), or whose
/// commit holds fewer records than the largest commit of its limits ([`driver::commit_items_min`]). No record and no
/// commit of the suite, those of the driver's own commits included, is past either bound. The commits of each case
/// reach the binding, so the measure is not empty.
#[test]
fn no_commit_of_the_suite_is_past_the_least_record_bound_or_commit_bound() {
    let (longest, items) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let report = ready(suite::run(|| Measured {
        memory: Memory::new(Schedule::None),
        longest: Arc::clone(&longest),
        items: Arc::clone(&items),
    }));
    assert_eq!(report, Report::default(), "{report}");
    let (longest, items) = (longest.load(Ordering::Relaxed), items.load(Ordering::Relaxed));
    assert!(longest > 0, "no commit reached the binding");
    assert!(longest <= driver::record_bytes_min(Limits::default()), "{longest}");
    let least = driver::commit_items_min(Limits::default(), &Memory::new(Schedule::None).declaration());
    assert!(items <= least, "{items}");
}

/// One-record shares and one-record shards obey the same contract as larger groups.
/// Even the largest shard count needs storage only for occupied shards.
#[test]
fn one_record_shares_and_sparse_shards_pass_every_case() {
    for capacity in [
        SHARDED,
        Capacity {
            records_max: 4,
            share_max: 1,
            shards: NonZeroUsize::MIN,
        },
        Capacity {
            records_max: usize::MAX,
            share_max: 1,
            shards: NonZeroUsize::MAX,
        },
    ] {
        let report = ready(suite::run(|| Memory::new(Schedule::None).with_capacity(capacity)));
        assert_eq!(report, Report::default(), "{capacity:?}: {report}");
    }
}

/// A binding with a clock record, as a store that reads no clock in a conditional write keeps one, passes each case: each
/// driver of the suite raises the record at its start.
#[test]
fn a_binding_with_a_clock_record_passes_every_case() {
    let report = ready(suite::run(|| Memory::new(Schedule::None).with_clock_record()));
    assert_eq!(report, Report::default(), "{report}");
}

/// A binding whose atomic commit holds 100 records, as a DynamoDB transaction does, passes each case: the suite takes
/// the most dependencies whose largest commit fits it, and the binding refuses each larger commit.
#[test]
fn a_binding_with_a_small_commit_passes_every_case_at_the_limits_that_fit_it() {
    let small = Size {
        items: 100,
        bytes: usize::MAX,
    };
    let report = ready(suite::run(|| Memory::new(Schedule::None).with_commit(small)));
    assert_eq!(report, Report::default(), "{report}");
}

/// The memory binding passes each case of the suite, and its declaration selects each case.
#[test]
fn the_memory_binding_passes_every_case() {
    let report = ready(suite::run(|| Memory::new(Schedule::None)));
    assert_eq!(report, Report::default(), "{report}");
}

/// A move from one memory binding to another passes each case of an authority export.
#[test]
fn a_move_between_memory_bindings_passes_every_case() {
    let new = || Memory::new(Schedule::None);
    let report = ready(suite::moves(new, new));
    assert_eq!(report, Report::default(), "{report}");
}

/// Each broken binding fails each case that names its defect. The write-skew binding passes each other case, so the
/// suite needs its absence-race case.
#[test]
fn each_broken_binding_fails_the_case_that_names_its_defect() {
    for defect in Defect::ALL {
        let report = ready(suite::run(|| Broken::new(defect)));
        let failed: Vec<Case> = report.failures.iter().map(|failure| failure.case).collect();
        let named = defect.cases().iter().all(|case| failed.contains(case));
        assert!(named, "{defect:?}:\n{report}");
        if defect == Defect::WriteSkew {
            assert_eq!(failed, [Case::AbsenceRace], "{report}");
        }
    }
}

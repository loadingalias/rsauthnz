//! The store of a site in a directory: one server, and no database.
//!
//! The store is a log of writes. A commit appends its writes as one frame, and its answer waits for a sync of the disk. One
//! sync serves each commit that waits for it, so the time of a sync does not limit the commits. Each read comes from memory,
//! and waits only for a write of its own record that no sync made durable yet. So no answer tells of a write that a crash
//! can lose.
//!
//! A start reads the log to the first torn frame, and writes it again with the current records alone. A copy of the file
//! [`STORE_FILE`] is a backup at any time. The restore journal is a second log, in a directory outside the failure domain of
//! the backups. A lock file in each directory keeps a second process out.

mod form;

use core::fmt;
use core::mem;
use core::num::NonZeroUsize;
use core::ops::Bound;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rsauthnz::id::AuthorityVersion;
use rsauthnz::store::journal::{Append, Mark};
use rsauthnz::store::{
    self, Capacity, Clock, Commit, CrashInjection, CrashLoss, Declaration, Entry, Expiry, Import, Insert, Inserted,
    Installed, Instance, Isolation, Journal, JournalWrite, Kind, Reclaim, Record, Restore, Retention, Sequence, Store,
    audit_key, intent_records, outcome_of, outcome_record, policy_key, retained,
};
use rsauthnz::time::Reading;
use rsauthnz::transition::{Change, Dependency, Key, Proposal};

/// The most bytes in one record. It is above [`record_bytes_min`](rsauthnz::store::driver::record_bytes_min) of the
/// default limits.
const RECORD_BYTES_MAX: usize = 1 << 20;

/// The store log is written again when it is this many bytes longer than twice its length after the last time.
const GARBAGE_BYTES_MAX: u64 = 64 << 20;

/// The name of the store log in the store directory.
pub const STORE_FILE: &str = "store";

/// The name of the journal in the journal directory.
pub const JOURNAL_FILE: &str = "journal";

/// The name of the last store instance number, in the journal directory.
pub const INSTANCE_FILE: &str = "instance";

/// The name of the lock file in each directory.
const LOCK_FILE: &str = "lock";

/// A handle of the store in a directory. The clones of a handle share one store.
#[derive(Clone)]
pub struct Files(Arc<Shared>);

struct Shared {
    directory: PathBuf,
    journal: PathBuf,
    declaration: Declaration,
    clock: Box<dyn Fn() -> Reading + Send + Sync>,
    /// The open files: `None` before the first start, and from an error to the next one.
    open: Mutex<Option<Open>>,
    /// The number of times that the files opened.
    opens: AtomicU64,
    /// The turn to sync. The sync of the caller before mostly serves the next callers too.
    turn: tokio::sync::Mutex<()>,
}

impl fmt::Debug for Files {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let directory = &self.0.directory;
        f.debug_struct("Files")
            .field("directory", directory)
            .finish_non_exhaustive()
    }
}

/// The open files and the current records.
#[derive(Debug)]
struct Open {
    directory: PathBuf,
    /// Which opening this is. No later one knows whether a write that waited in this one is durable.
    opened: u64,
    instance: Instance,
    records: Records,
    store: Log,
    /// The length at which the store log is written again.
    len_max: u64,
    journal: Entries,
    /// The number of the last write to a log, and of the last one that is durable.
    written: u64,
    synced: u64,
    /// The last write of each record that is not durable yet.
    unsynced: BTreeMap<Key, u64>,
    /// Exclusive access to the directories.
    _locks: [File; 2],
}

#[derive(Debug)]
struct Log {
    file: Arc<File>,
    len: u64,
    /// Whether the file has a write that no sync follows.
    dirty: bool,
}

/// The restore journal.
#[derive(Debug)]
struct Entries {
    log: Log,
    /// The sequence and the offset of each entry.
    offsets: Vec<(Sequence, u64)>,
    head: Mark,
}

#[derive(Debug, Default)]
struct Records {
    by_key: BTreeMap<Key, Record>,
    /// The end and the key of each record with an end, by [`groups`].
    ends: BTreeMap<Box<[u8]>, BTreeSet<(Duration, Key)>>,
}

/// A record to write, or `None` to remove it.
type Write = (Key, Option<Record>);

/// The cause of a failed primitive. No error holds the bytes of a record.
#[derive(Debug)]
pub enum Error {
    /// A file operation failed. The text of an error at a start names the file.
    Io(io::Error),
    /// The store stopped at an earlier error, or no start opened it.
    Stopped,
    /// A file of the store is missing or damaged.
    Form,
    /// Another process has the directory open.
    Locked,
    /// The logs have no valid instance number beside them, or the number cannot advance.
    Instance,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Stopped => f.write_str("the store stopped at an earlier error"),
            Self::Form => f.write_str("a file of the store is missing or damaged, so restore a backup"),
            Self::Locked => f.write_str("another process has the store open, so stop it first"),
            Self::Instance => write!(
                f,
                "the store has no valid file \"{INSTANCE_FILE}\", so restore a backup"
            ),
        }
    }
}

impl core::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl Files {
    /// The store in `directory` with its restore journal in the directory `journal`. Its first start makes both. The store
    /// keeps each audit and each outcome record for its `retention`, and the replay records of `signatures` in one shard.
    /// Each step with a deadline reads `clock`.
    #[must_use]
    pub fn new(
        directory: PathBuf,
        journal: PathBuf,
        retention: Retention,
        signatures: Capacity,
        clock: impl Fn() -> Reading + Send + Sync + 'static,
    ) -> Self {
        let declaration = Declaration {
            isolation: Isolation::Serializable,
            crash_loss: CrashLoss::Unsynced,
            retention,
            crash_injection: CrashInjection::Unsupported,
            restore: Restore::Journal {
                location: journal.to_string_lossy().into(),
                failure_domain: "the operator selects the directory".into(),
            },
            key_bytes_max: Key::BYTES_MAX,
            clock: Clock::Step,
            signatures: Capacity {
                shards: NonZeroUsize::MIN,
                ..signatures
            },
            record_bytes_max: RECORD_BYTES_MAX,
            // One frame holds a commit of any size.
            commit_items_max: usize::MAX,
            commit_bytes_max: usize::MAX,
        };
        Self(Arc::new(Shared {
            directory,
            journal,
            declaration,
            clock: Box::new(clock),
            open: Mutex::default(),
            opens: AtomicU64::default(),
            turn: tokio::sync::Mutex::default(),
        }))
    }

    /// Puts the file `backup`, a copy of the file [`STORE_FILE`] of this store, in the place of that file. Then apply the
    /// journal with [`Builder::restore`](rsauthnz::auth::Builder::restore), before a server starts.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] while a server runs, and [`Error::Io`] or [`Error::Form`] for a file that is no backup. The file of
    /// the store then stays as it is.
    pub fn put_back(&self, backup: &Path) -> Result<(), Error> {
        let directory = &self.0.directory;
        let _lock = lock(directory)?;
        Records::read(backup)?.log(directory)?;
        Ok(())
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Option<Open>> {
        self.open.lock().unwrap_or_else(|poison: PoisonError<_>| {
            // A panic left the records unknown, so the next start reads them again.
            let mut open = poison.into_inner();
            *open = None;
            self.open.clear_poison();
            open
        })
    }

    /// Runs `step` on the open files. An error stops the store, because nobody then knows the end of a log.
    fn step<T>(&self, step: impl FnOnce(&mut Open) -> Result<T, Error>) -> Result<T, Error> {
        let mut open = self.lock();
        let result = step(open.as_mut().ok_or(Error::Stopped)?);
        if result.is_err() {
            *open = None;
        }
        result
    }

    /// The answer of `step`, once the last write that it tells of is durable. `step` gives the number of that write.
    async fn answer<T>(&self, step: impl FnOnce(&mut Open) -> Result<(T, u64), Error>) -> Result<T, Error> {
        let (answer, waits) = self.step(|open| {
            let (answer, number) = step(open)?;
            Ok((answer, (number > open.synced).then_some((open.opened, number))))
        })?;
        if let Some((opened, number)) = waits {
            self.sync(opened, number).await?;
        }
        Ok(answer)
    }

    /// Returns when the write `number` of the opening `opened` is durable.
    async fn sync(&self, opened: u64, number: u64) -> Result<(), Error> {
        let _turn = self.turn.lock().await;
        let (logs, written) = {
            let mut open = self.lock();
            let open = open.as_mut().filter(|open| open.opened == opened);
            let open = open.ok_or(Error::Stopped)?;
            if open.synced >= number {
                return Ok(());
            }
            let logs = [&mut open.store, &mut open.journal.log];
            let dirty = logs.map(|log| mem::take(&mut log.dirty).then(|| Arc::clone(&log.file)));
            (dirty, open.written)
        };
        // The lock is free in this wait for the disk, so each other caller reads and appends.
        let synced = logs.iter().flatten().try_for_each(|log| log.sync_data());
        self.step(|open| {
            synced?;
            open.synced = written;
            open.unsynced.retain(|_, number| *number > written);
            Ok(())
        })
    }

    /// Opens the files and gives their instance. A start takes an instance above the installed one and `start`. A join
    /// (`None`) keeps the installed one, and leaves open files open.
    async fn open(&self, start: Option<Instance>) -> Result<Instance, Error> {
        // No sync is in flight in this turn.
        let _turn = self.turn.lock().await;
        let mut open = self.lock();
        if let (Some(open), None) = (&*open, start) {
            return Ok(open.instance);
        }
        *open = None;
        let (directory, journal) = (&self.directory, &self.journal);
        let locks = [lock(directory)?, lock(journal)?];
        let instance = install(directory, journal, start)?;
        let (journal, store) = (Entries::open(journal)?, directory.join(STORE_FILE));
        let records = if store.try_exists()? {
            Records::read(&store)?
        } else {
            // The first start makes the store log before the journal has an entry.
            journal.offsets.is_empty().ok_or(Error::Form)?;
            Records::default()
        };
        let store = records.log(directory)?;
        *open = Some(Open {
            directory: directory.clone(),
            opened: self.opens.fetch_add(1, Ordering::Relaxed),
            instance,
            records,
            len_max: len_max(&store),
            store,
            journal,
            written: 0,
            synced: 0,
            unsynced: BTreeMap::new(),
            _locks: locks,
        });
        Ok(instance)
    }

    /// The answer of `step` for a store that no start opened. The store then has the installed instance `Instance(0)`.
    async fn import(
        &self,
        step: impl FnOnce(&mut Open) -> Result<(Installed, u64), Error>,
    ) -> Result<Installed, Error> {
        if self.open(None).await? != Instance(0) {
            return Ok(Installed::Open);
        }
        self.answer(step).await
    }
}

/// The length at which the log `compact`, which has the current records alone, is written again.
const fn len_max(compact: &Log) -> u64 {
    compact.len.saturating_mul(2).saturating_add(GARBAGE_BYTES_MAX)
}

impl Open {
    /// The number of the last write of a record of `keys` that is not durable, or 0.
    fn unsynced<'a>(&self, keys: impl IntoIterator<Item = &'a Key>) -> u64 {
        let numbers = keys.into_iter().filter_map(|key| self.unsynced.get(key));
        numbers.copied().max().unwrap_or(0)
    }

    /// Applies `writes`, and appends them to the store log as one frame.
    fn write(&mut self, writes: Vec<Write>) -> Result<(), Error> {
        let frame = form::frame(&form::writes(writes.iter().map(|(key, record)| (key, record.as_ref()))));
        self.written += 1;
        for (key, record) in writes {
            self.unsynced.insert(key.clone(), self.written);
            self.records.apply(key, record);
        }
        if self.store.len.saturating_add(frame.len() as u64) < self.len_max {
            return self.store.append(&frame);
        }
        self.store = self.records.log(&self.directory)?;
        self.len_max = len_max(&self.store);
        Ok(())
    }

    /// The replay insert of `insert` at the reading `now`.
    fn insert(&mut self, insert: &Insert, now: Reading, capacity: &Capacity) -> Result<Inserted, Error> {
        if !insert.admits(self.records.by_key.get(&store::floor_key()), self.instance) {
            return Ok(Inserted::Floor);
        }
        if self.records.by_key.contains_key(insert.key()) {
            return Ok(Inserted::Present);
        }
        let Some(mut writes) = self
            .records
            .reclaims([insert.key()], &[], now.earliest().ok(), capacity)
        else {
            return Ok(Inserted::Full);
        };
        if store::expired(Some(insert.deadline()), now) {
            return Ok(Inserted::Expired);
        }
        writes.push((insert.key().clone(), Some(insert.record())));
        self.write(writes)?;
        Ok(Inserted::Accepted)
    }

    /// The commit of `proposal` at the reading `now`.
    fn commit(
        &mut self,
        proposal: &Proposal,
        instance: Instance,
        now: Reading,
        declaration: &Declaration,
    ) -> Result<Commit, Error> {
        if instance != self.instance {
            return Ok(Commit::Superseded);
        }
        if let Some(record) = self.records.by_key.get(&outcome_record(proposal).0) {
            let operation = outcome_of(&proposal.operation().id, record).ok_or(Error::Form)?;
            return Ok(Commit::Recorded(operation));
        }
        if !proposal
            .dependencies()
            .iter()
            .all(|dependency| self.records.holds(dependency))
        {
            return Ok(Commit::Conflict);
        }
        // The lock holds the step, so no commit lands between the reading and the write.
        if store::expired(proposal.deadline(), now) {
            return Ok(Commit::Expired);
        }
        let changes = proposal.changes().iter().map(|change| match change {
            Change::Write {
                key,
                version,
                end,
                data,
            } => {
                let record = Record {
                    version: version.clone(),
                    end: *end,
                    data: data.clone(),
                };
                (key.clone(), Some(record))
            }
            Change::End(key) => (key.clone(), None),
        });
        let changes: Vec<Write> = changes.collect();
        let written = changes
            .iter()
            .filter(|(_, record)| record.is_some())
            .map(|(key, _)| key);
        let changed: Vec<_> = changes.iter().map(|(key, _)| key).collect();
        let before = now.earliest().ok();
        let Some(mut writes) = self
            .records
            .reclaims(written, &changed, before, &declaration.signatures)
        else {
            return Ok(Commit::Full);
        };
        writes.extend(changes);
        let (audit, outcome) = retained(proposal, declaration.retention);
        let position = audit_key(self.records.last_audit(), self.instance, &proposal.operation().id);
        let intents = intent_records(proposal).map_err(|_| Error::Form)?;
        let records = intents.into_iter().chain([(position, audit), outcome]);
        writes.extend(records.map(|(key, record)| (key, Some(record))));
        self.write(writes)?;
        Ok(Commit::Accepted)
    }
}

/// The groups of `key`: its kind, and the share of a replay record.
fn groups(key: &Key) -> impl Iterator<Item = &[u8]> {
    key.as_bytes().get(..1).into_iter().chain(store::share(key))
}

impl Records {
    /// The records of the store log `path`. Its first frame is durable before the log has its name, so a log with no valid
    /// first frame is damaged.
    fn read(path: &Path) -> Result<Self, Error> {
        let bytes = fs::read(path).map_err(at(path))?;
        let (frames, _) = form::frames(&bytes);
        (!frames.is_empty()).ok_or(Error::Form)?;
        let mut records = Self::default();
        for (_, payload) in frames {
            for (key, record) in form::read_writes(payload).ok_or(Error::Form)? {
                records.apply(key, record);
            }
        }
        Ok(records)
    }

    /// The last key of the audit log. No instance number reaches the end of the range.
    fn last_audit(&self) -> Option<&Key> {
        let [first, end] =
            [&[][..], &[u8::MAX; 8]].map(|id| Kind::Audit.key(id).expect("a key of at most 9 bytes is valid"));
        self.by_key.range(first..end).next_back().map(|(key, _)| key)
    }

    /// Writes `record` at `key`, or removes the record of `key` for `None`.
    fn apply(&mut self, key: Key, record: Option<Record>) {
        if let Some(end) = self.by_key.remove(&key).and_then(|old| old.end) {
            for group in groups(&key) {
                if let Some(ends) = self.ends.get_mut(group) {
                    ends.remove(&(end, key.clone()));
                    if ends.is_empty() {
                        self.ends.remove(group);
                    }
                }
            }
        }
        let Some(record) = record else { return };
        if let Some(end) = record.end {
            for group in groups(&key) {
                self.ends.entry(group.into()).or_default().insert((end, key.clone()));
            }
        }
        self.by_key.insert(key, record);
    }

    /// The removals that make room for the new records at `written`: for each replay record that does not fit `capacity`,
    /// the ended record with the earliest end where [`store::reclaim`] gives, and never a record at a key of `kept`. A
    /// record has ended when its end is before `before`. `None` when one removal cannot make room.
    fn reclaims<'a>(
        &self,
        written: impl IntoIterator<Item = &'a Key>,
        kept: &[&Key],
        before: Option<Duration>,
        capacity: &Capacity,
    ) -> Option<Vec<Write>> {
        let (mut added, mut removed): (Vec<&Key>, Vec<&Key>) = (Vec::new(), Vec::new());
        for key in written {
            let Some(share) = store::share(key) else {
                continue;
            };
            if self.by_key.contains_key(key) || added.contains(&key) {
                continue;
            }
            let all = &[Kind::Signature as u8][..];
            let count = |group: &[u8]| {
                let of = |keys: &[&Key]| keys.iter().filter(|key| key.as_bytes().starts_with(group)).count();
                let held = self.ends.get(group).map_or(0, BTreeSet::len);
                held + of(&added) - of(&removed)
            };
            let (records, held) = (count(all), count(share));
            if let Some(reclaim) = store::reclaim(capacity, records, held) {
                let group = match reclaim {
                    Reclaim::Share => share,
                    Reclaim::Shard => all,
                };
                let ended = self.ends.get(group)?.iter();
                let mut ended = ended.take_while(|(end, _)| before.is_some_and(|before| *end < before));
                let (_, ended) = ended.find(|(_, key)| !removed.contains(&key) && !kept.contains(&key))?;
                let same = usize::from(ended.as_bytes().starts_with(share));
                if !capacity.admits(records - 1, held - same) {
                    return None;
                }
                removed.push(ended);
            }
            added.push(key);
        }
        Some(removed.into_iter().map(|key| (key.clone(), None)).collect())
    }

    /// Whether `dependency` holds.
    fn holds(&self, dependency: &Dependency) -> bool {
        let at = |key: &Key, version: &AuthorityVersion| {
            self.by_key.get(key).is_some_and(|record| record.version == *version)
        };
        match dependency {
            Dependency::Version(key, version) => at(key, version),
            Dependency::Policy(version) => at(&policy_key(version.owner()), version),
            Dependency::Absent(key) => !self.by_key.contains_key(key),
        }
    }

    /// Replaces the store log in `directory` with a durable one of the current records alone.
    fn log(&self, directory: &Path) -> Result<Log, Error> {
        let records = self.by_key.iter().map(|(key, record)| (key, Some(record)));
        let frame = form::frame(&form::writes(records));
        Ok(Log {
            file: Arc::new(replace(directory, STORE_FILE, &frame)?),
            len: frame.len() as u64,
            dirty: false,
        })
    }
}

impl Log {
    fn append(&mut self, frame: &[u8]) -> Result<(), Error> {
        self.dirty = true;
        (&*self.file).write_all(frame)?;
        self.len += frame.len() as u64;
        Ok(())
    }
}

impl Entries {
    /// Opens the journal in `directory`, and makes its entries durable. It drops a torn last frame.
    fn open(directory: &Path) -> Result<Self, Error> {
        let path = directory.join(JOURNAL_FILE);
        let file = private().read(true).append(true).create(true).open(&path);
        let mut file = file.map_err(at(&path))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let (frames, end) = form::frames(&bytes);
        let (mut offsets, mut head) = (Vec::with_capacity(frames.len()), Mark::EMPTY);
        for (offset, payload) in frames {
            let (sequence, data) = form::read_entry(payload).ok_or(Error::Form)?;
            offsets.push((sequence, offset as u64));
            head = Mark::of(sequence, data);
        }
        file.set_len(end as u64)?;
        file.sync_data()?;
        sync_directory(directory)?;
        Ok(Self {
            log: Log {
                file: Arc::new(file),
                len: end as u64,
                dirty: false,
            },
            offsets,
            head,
        })
    }

    fn push(&mut self, entry: &Entry) -> Result<(), Error> {
        self.offsets.push((entry.sequence, self.log.len));
        self.log
            .append(&form::frame(&form::entry(entry.sequence, &entry.data)))?;
        self.head = Mark::of(entry.sequence, &entry.data);
        Ok(())
    }

    /// At most `limit` entries after `after`, in one read of the file.
    fn read(&self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, Error> {
        let first = self.offsets.partition_point(|(sequence, _)| *sequence <= after);
        let offset = |at: usize| self.offsets.get(at).map_or(self.log.len, |(_, offset)| *offset);
        let (from, to) = (offset(first), offset(first.saturating_add(limit.get())));
        let mut bytes = vec![0; usize::try_from(to - from).map_err(|_| Error::Form)?];
        let mut file = &*self.log.file;
        file.seek(SeekFrom::Start(from))?;
        file.read_exact(&mut bytes)?;
        let (frames, end) = form::frames(&bytes);
        (end == bytes.len()).then_some(()).ok_or(Error::Form)?;
        let entries = frames.into_iter().map(|(_, payload)| {
            let (sequence, data) = form::read_entry(payload).ok_or(Error::Form)?;
            let data = data.into();
            Ok(Entry { sequence, data })
        });
        entries.collect()
    }
}

impl Store for Files {
    type Error = Error;

    fn declaration(&self) -> Declaration {
        self.0.declaration.clone()
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, Error> {
        self.0.open(Some(after)).await
    }

    async fn instance(&mut self) -> Result<Instance, Error> {
        if !self.0.journal.join(INSTANCE_FILE).try_exists()? {
            return Ok(Instance(0));
        }
        self.0.open(None).await
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, Error> {
        let [record] = self.read_keys([key]).await?;
        Ok(record)
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], Error> {
        let read = |open: &mut Open| {
            let records = keys.map(|key| open.records.by_key.get(key).cloned());
            Ok((records, open.unsynced(keys)))
        };
        self.0.answer(read).await
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, Error> {
        let Shared { clock, declaration, .. } = &*self.0;
        let step = |open: &mut Open| Ok((open.insert(insert, clock(), &declaration.signatures)?, open.written));
        self.0.answer(step).await
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, Error> {
        let Shared { clock, declaration, .. } = &*self.0;
        let step = |open: &mut Open| Ok((open.commit(proposal, instance, clock(), declaration)?, open.written));
        self.0.answer(step).await
    }

    /// The steps run one at a time, so each commit that follows has a later key.
    async fn settle(&mut self, _: Option<&Key>) -> Result<Option<Key>, Error> {
        let step = |open: &mut Open| {
            let last = open.records.last_audit().cloned();
            let number = open.unsynced(&last);
            Ok((last, number))
        };
        self.0.answer(step).await
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, Error> {
        self.0.step(|open| {
            let ends = open.records.ends.get(&[kind as u8][..]).into_iter().flatten();
            let ended = ends.take_while(|(end, _)| *end < before).take(limit.get());
            Ok(ended.map(|(_, key)| key.clone()).collect())
        })
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, Error> {
        let step = |open: &mut Open| {
            if instance != open.instance {
                return Ok((Expiry::Superseded, 0));
            }
            let records = &open.records.by_key;
            let ended = |key: &&Key| {
                records
                    .get(*key)
                    .and_then(|record| record.end)
                    .is_some_and(|end| end < before)
            };
            let writes: Vec<_> = keys.iter().filter(ended).map(|key| (key.clone(), None)).collect();
            let removed = writes.len();
            if removed > 0 {
                open.write(writes)?;
            }
            Ok((Expiry::Removed(removed), open.written))
        };
        self.0.answer(step).await
    }

    /// Each step reads the clock ([`Clock::Step`]), so the store has no clock record.
    async fn raise_clock(&mut self, _: Duration) -> Result<store::Raise, Error> {
        Ok(store::Raise::Done)
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, Error> {
        let from = match after {
            Some(after) if after >= prefix => Bound::Excluded(after),
            _ => Bound::Included(prefix),
        };
        let bounds = (from, Bound::Unbounded);
        let of = |key: &Key| key.as_bytes().starts_with(prefix.as_bytes());
        let step = |open: &mut Open| {
            let records = open
                .records
                .by_key
                .range::<Key, _>(bounds)
                .take_while(|(key, _)| of(key));
            let page = records
                .take(limit.get())
                .map(|(key, record)| (key.clone(), record.clone()));
            let unsynced = open.unsynced.range::<Key, _>(bounds).take_while(|(key, _)| of(key));
            Ok((page.collect(), unsynced.map(|(_, number)| *number).max().unwrap_or(0)))
        };
        self.0.answer(step).await
    }
}

impl Journal for Files {
    type Error = Error;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, Error> {
        self.0.step(|open| {
            if open.instance != instance || append.after() != open.journal.head {
                return Ok(JournalWrite::Conflict);
            }
            open.journal.push(append.entry())?;
            open.written += 1;
            Ok(JournalWrite::Accepted)
        })
    }

    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, Error> {
        let step = |open: &mut Open| {
            if open.instance != instance {
                return Ok((JournalWrite::Conflict, 0));
            }
            Ok((JournalWrite::Accepted, open.written))
        };
        self.0.answer(step).await
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, Error> {
        let step = |open: &mut Open| {
            let number = if open.journal.log.dirty { open.written } else { 0 };
            Ok((open.journal.read(after, limit)?, number))
        };
        self.0.answer(step).await
    }
}

impl Import for Files {
    async fn install(&mut self, records: &[(Key, Record)]) -> Result<Installed, Error> {
        let step = |open: &mut Open| {
            if records.iter().any(|(key, _)| open.records.by_key.contains_key(key)) {
                return Ok((Installed::Occupied, 0));
            }
            open.write(
                records
                    .iter()
                    .map(|(key, record)| (key.clone(), Some(record.clone())))
                    .collect(),
            )?;
            Ok((Installed::Accepted, open.written))
        };
        self.0.import(step).await
    }

    async fn install_journal(&mut self, after: Mark, entries: &[Entry]) -> Result<Installed, Error> {
        let step = |open: &mut Open| {
            let journal = &mut open.journal;
            if journal.offsets.is_empty() {
                journal.head = after;
            }
            if journal.head != after {
                return Ok((Installed::Occupied, 0));
            }
            entries.iter().try_for_each(|entry| journal.push(entry))?;
            open.written += 1;
            Ok((Installed::Accepted, open.written))
        };
        self.0.import(step).await
    }
}

/// Puts `path` before the text of an error of its file.
fn at(path: &Path) -> impl FnOnce(io::Error) -> Error {
    move |error| Error::Io(io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

/// The options of a file that only the user of the program can open.
fn private() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// Makes the directory `path`, which only the user of the program can open.
pub(crate) fn make(path: &Path) -> Result<(), Error> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(path).map_err(at(path))
}

/// Replaces the file `name` in `directory` with `bytes` durably, and gives the new file, open at its end.
fn replace(directory: &Path, name: &str, bytes: &[u8]) -> Result<File, Error> {
    let new = directory.join(format!("{name}.new"));
    let file = private().write(true).create(true).truncate(true).open(&new);
    let mut file = file.map_err(at(&new))?;
    file.write_all(bytes)?;
    file.sync_data()?;
    fs::rename(&new, directory.join(name))?;
    sync_directory(directory)?;
    Ok(file)
}

/// Makes the names in `directory` durable.
fn sync_directory(directory: &Path) -> Result<(), Error> {
    Ok(File::open(directory)?.sync_all()?)
}

/// Makes `directory`, and holds exclusive access to it until the returned file closes.
fn lock(directory: &Path) -> Result<File, Error> {
    make(directory)?;
    let path = directory.join(LOCK_FILE);
    let file = private().write(true).create(true).truncate(false).open(&path);
    let file = file.map_err(at(&path))?;
    file.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => Error::Locked,
        TryLockError::Error(error) => Error::Io(error),
    })?;
    Ok(file)
}

/// The instance of the files, while the caller holds their locks: one above the installed one and `start`, or the
/// installed one for `None`. New files have `Instance(0)` installed.
fn install(directory: &Path, journal: &Path, start: Option<Instance>) -> Result<Instance, Error> {
    let path = journal.join(INSTANCE_FILE);
    let installed = match fs::read(&path) {
        Ok(number) => u64::from_le_bytes(number.as_slice().try_into().map_err(|_| Error::Instance)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // A log that lost its number could get an old number a second time.
            for log in [directory.join(STORE_FILE), journal.join(JOURNAL_FILE)] {
                (!log.try_exists()?).ok_or(Error::Instance)?;
            }
            0
        }
        Err(error) => return Err(at(&path)(error)),
    };
    let instance = match start {
        Some(after) => installed.max(after.0).checked_add(1).ok_or(Error::Instance)?,
        None => installed,
    };
    replace(journal, INSTANCE_FILE, &instance.to_le_bytes())?;
    Ok(Instance(instance))
}

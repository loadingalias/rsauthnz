//! The store in a directory keeps the storage contract: it passes the conformance suite with and without a journal, and a
//! start after a crash serves the durable state.
#![cfg(unix)]

// `cfg(test)` marks the shared test modules as test code for Clippy.
#[cfg(test)]
#[path = "../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the erasure uses a part of the test authenticator of the core")]
mod authenticator;
#[path = "../../tests/support/clock.rs"]
mod clock;
#[cfg(test)]
#[path = "../../tests/support/erasure.rs"]
mod erasure;
#[path = "../../tests/support/person.rs"]
mod person;
#[path = "../../tests/support/vault.rs"]
mod vault;

use core::assert_matches;
use core::fmt;
use core::mem::DropGuard;
use core::num::NonZeroUsize;
use core::ops::RangeBounds;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::{env, process};

use rsauthnz::cbor::Value;
use rsauthnz::id::{AuthorityVersion, Id, Principal};
use rsauthnz::limits::Limits;
use rsauthnz::store::journal::{Append, Body, Floor, Mark};
use rsauthnz::store::{
    Capacity, Commit, CrashInjection, Declaration, Entry, Expiry, Import, Insert, Inserted, Installed, Instance,
    Journal, JournalWrite, Kind, Raise, Record, Restore, Retention, Sequence, Store,
};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Audit, Key, OperationId, Proposal};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_conformance::suite::{self, Case, Fault, Report, Subject};
use rsauthnz_site::files::{Error, Files, INSTANCE_FILE, JOURNAL_FILE, STORE_FILE};

/// The two values differ, so the `Retention` case checks each record against its own.
const RETENTION: Retention = Retention {
    audit: Duration::from_secs(2 * 86_400),
    outcome: Duration::from_secs(86_400),
};

/// The suite fills a shard.
const CAPACITY: Capacity = Capacity {
    records_max: 256,
    share_max: 32,
    shards: NonZeroUsize::MIN,
};

const NOW: Reading = Reading::new(
    Duration::from_secs(1_000),
    Some(Duration::from_secs(1)),
    ReadingSource::Caller,
);

/// The output of `future`. A future of the store is ready at its first poll when no other caller has the turn.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
    .expect("the store is ready at its first poll")
}

/// A new empty directory for the test `name`, which the guard removes.
fn scratch(name: &str) -> DropGuard<PathBuf, impl FnOnce(PathBuf)> {
    let dir = env::temp_dir().join(format!("rsauthnz-site-{}-{name}", process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("the test can remove a directory of an earlier run");
    }
    fs::create_dir_all(&dir).expect("the test can make its directory");
    DropGuard::new(dir, |dir| {
        fs::remove_dir_all(dir).expect("the test can remove its directory")
    })
}

/// The journal of a store in `dir`.
fn journal(dir: &Path) -> Restore {
    Restore::Journal {
        location: dir.join("journal").to_string_lossy().into(),
        failure_domain: "the scratch directory of the test".into(),
    }
}

/// The store with the controls of the suite. Each fault leaves in the files what a crash leaves there, and the next start
/// reads them.
#[derive(Clone)]
struct Crashing(Arc<Disk>);

struct Disk {
    store: PathBuf,
    journal: Option<PathBuf>,
    /// Gives the store of a new process.
    open: Box<dyn Fn() -> Files + Send + Sync>,
    files: Mutex<Files>,
    clock: Arc<Mutex<Reading>>,
    fault: Mutex<Option<Fault>>,
    /// The length of the journal at the last sync that returned.
    synced: Mutex<u64>,
}

/// The cause of a failed primitive: of the store, or the crash of a fault.
#[derive(Debug)]
enum Failure {
    Store(Error),
    Crash(Fault),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Crash(fault) => write!(f, "the crash {fault:?}"),
        }
    }
}

impl core::error::Error for Failure {}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().expect("no step of the test panicked")
}

/// The length of the file `path`, or 0 when it does not exist.
fn len(path: &Path) -> u64 {
    fs::metadata(path).map_or(0, |file| file.len())
}

/// Cuts the file `path` at `len`.
fn cut(path: &Path, len: u64) {
    let file = File::options().write(true).open(path).expect("a file of the store");
    file.set_len(len).expect("a shorter file");
}

impl Crashing {
    fn new(dir: &Path, restore: Restore) -> Self {
        let store = dir.join("store");
        let journal = match &restore {
            Restore::Journal { location, .. } => Some(Path::new(&**location).join(JOURNAL_FILE)),
            Restore::Unsupported => None,
        };
        let clock = Arc::new(Mutex::new(NOW));
        let open = {
            let (store, clock) = (store.clone(), Arc::clone(&clock));
            move || {
                let clock = Arc::clone(&clock);
                Files::new(store.clone(), restore.clone(), RETENTION, CAPACITY, move || {
                    *lock(&clock)
                })
            }
        };
        Self(Arc::new(Disk {
            store: store.join(STORE_FILE),
            journal,
            files: Mutex::new(open()),
            open: Box::new(open),
            clock,
            fault: Mutex::default(),
            synced: Mutex::default(),
        }))
    }

    fn files(&self) -> Files {
        lock(&self.0.files).clone()
    }

    /// Takes the fault when it is `fault`.
    fn fails(&self, fault: Fault) -> bool {
        lock(&self.0.fault).take_if(|next| *next == fault).is_some()
    }

    /// Cuts the journal at its last sync.
    fn lose_appends(&self) {
        let journal = self.0.journal.as_ref().expect("a store with a journal");
        cut(journal, *lock(&self.0.synced));
    }

    fn note_sync(&self) {
        if let Some(journal) = &self.0.journal {
            *lock(&self.0.synced) = len(journal);
        }
    }
}

impl Subject for Crashing {
    type Snapshot = Vec<u8>;

    fn inject(&self, fault: Fault) {
        *lock(&self.0.fault) = Some(fault);
    }

    fn restart(&self) {
        *lock(&self.0.files) = (self.0.open)();
    }

    /// A copy of the file of a store that serves, as a backup makes it.
    fn snapshot(&self) -> Self::Snapshot {
        fs::read(&self.0.store).expect("the file of the store")
    }

    fn restore(&self, snapshot: &Self::Snapshot) {
        self.restart();
        self.lose_appends();
        fs::write(&self.0.store, snapshot).expect("the file of the store");
        ready(self.clone().start(Instance(0))).expect("a start");
    }

    fn lose(&self, sequences: impl RangeBounds<Sequence>) {
        let journal = self.0.journal.as_ref().expect("a store with a journal");
        let bytes = fs::read(journal).expect("the journal");
        let (mut rest, mut kept) = (&bytes[..], Vec::new());
        // A frame is the length of its payload, a checksum, and the payload, which starts with the sequence.
        while let Some(len) = rest.first_chunk().map(|len| u64::from_le_bytes(*len)) {
            let (frame, after) = rest.split_at(12 + usize::try_from(len).expect("a length"));
            let sequence = Sequence(u64::from_le_bytes(*frame[12..].first_chunk().expect("a sequence")));
            if !sequences.contains(&sequence) {
                kept.extend_from_slice(frame);
            }
            rest = after;
        }
        self.restart();
        fs::write(journal, kept).expect("the journal");
        self.note_sync();
        ready(self.clone().instance()).expect("the files open again");
    }

    fn set_clock(&self, now: Reading) {
        *lock(&self.0.clock) = now;
    }
}

impl Store for Crashing {
    type Error = Failure;

    fn declaration(&self) -> Declaration {
        Declaration {
            crash_injection: CrashInjection::Supported,
            ..self.files().declaration()
        }
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, Failure> {
        let instance = self.files().start(after).await?;
        self.note_sync();
        Ok(instance)
    }

    async fn instance(&mut self) -> Result<Instance, Failure> {
        Ok(self.files().instance().await?)
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, Failure> {
        Ok(Store::read(&mut self.files(), key).await?)
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], Failure> {
        Ok(self.files().read_keys(keys).await?)
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, Failure> {
        Ok(self.files().insert_replay(insert).await?)
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, Failure> {
        let before = len(&self.0.store);
        let commit = self.files().commit(proposal, instance).await?;
        if self.fails(Fault::CrashBeforeCommit) {
            // The disk has the first half of the frame.
            cut(&self.0.store, before.midpoint(len(&self.0.store)));
            self.restart();
            return Err(Failure::Crash(Fault::CrashBeforeCommit));
        }
        if self.fails(Fault::LostResponse) {
            self.restart();
            return Err(Failure::Crash(Fault::LostResponse));
        }
        Ok(commit)
    }

    async fn settle(&mut self, after: Option<&Key>) -> Result<Option<Key>, Failure> {
        Ok(self.files().settle(after).await?)
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, Failure> {
        Ok(self.files().candidates(kind, before, limit).await?)
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, Failure> {
        Ok(self.files().remove(keys, before, instance).await?)
    }

    async fn raise_clock(&mut self, latest: Duration) -> Result<Raise, Failure> {
        Ok(self.files().raise_clock(latest).await?)
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, Failure> {
        Ok(self.files().range(prefix, after, limit).await?)
    }
}

impl Journal for Crashing {
    type Error = Failure;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, Failure> {
        let write = self.files().append(append, instance).await?;
        if write == JournalWrite::Accepted && self.fails(Fault::CrashAfterAppend) {
            self.restart();
            self.lose_appends();
        }
        Ok(write)
    }

    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, Failure> {
        if self.fails(Fault::FailedSync) {
            self.restart();
            self.lose_appends();
            return Err(Failure::Crash(Fault::FailedSync));
        }
        let write = self.files().sync(instance).await?;
        self.note_sync();
        Ok(write)
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, Failure> {
        Ok(Journal::read(&mut self.files(), after, limit).await?)
    }
}

impl Import for Crashing {
    async fn install(&mut self, records: &[(Key, Record)]) -> Result<Installed, Failure> {
        Ok(self.files().install(records).await?)
    }

    async fn install_journal(&mut self, after: Mark, entries: &[Entry]) -> Result<Installed, Failure> {
        let installed = self.files().install_journal(after, entries).await?;
        self.note_sync();
        Ok(installed)
    }
}

/// A maker of stores in new directories under `root`. `restore` gives the restore support of a store in a directory.
fn stores(root: &Path, restore: fn(&Path) -> Restore) -> impl FnMut() -> Crashing {
    let mut stores = 0_u32;
    move || {
        stores += 1;
        let dir = root.join(stores.to_string());
        Crashing::new(&dir, restore(&dir))
    }
}

/// Runs the suite on a thread with the stack that it needs.
fn run(root: &Path, restore: fn(&Path) -> Restore) -> Report {
    ready(suite::run(stores(root, restore)))
}

#[test]
fn the_store_with_a_journal_passes_each_case_of_the_suite() {
    let root = scratch("journal");
    let report = run(&root, journal);
    assert!(report.failures.is_empty(), "{report}");
    assert!(report.skipped.is_empty(), "{report}");
}

#[test]
fn the_store_without_a_journal_passes_each_case_that_it_selects() {
    let root = scratch("no-journal");
    let report = run(&root, |_| Restore::Unsupported);
    assert!(report.failures.is_empty(), "{report}");
    // The guide skips only the restore cases of a store without a journal, so the commit case runs.
    assert!(!report.skipped.contains(&Case::Commit), "{report}");
}

#[test]
fn a_move_from_the_directory_to_the_memory_store_passes_each_case() {
    let root = scratch("move-out");
    let report = ready(suite::moves(stores(&root, journal), || Memory::new(Schedule::None)));
    assert!(report.failures.is_empty(), "{report}");
    assert!(report.skipped.is_empty(), "{report}");
}

#[test]
fn a_move_from_the_memory_store_to_the_directory_passes_each_case() {
    let root = scratch("move-in");
    let report = ready(suite::moves(|| Memory::new(Schedule::None), stores(&root, journal)));
    assert!(report.failures.is_empty(), "{report}");
    assert!(report.skipped.is_empty(), "{report}");
}

#[test]
fn an_erasure_deletes_the_person_from_the_files_also_after_a_restore() {
    let root = scratch("erasure");
    ready(erasure::journey(stores(&root, journal)()));
}

/// The store in `root` with a journal.
fn store(root: &Path) -> Files {
    Files::new(root.join("store"), journal(root), RETENTION, CAPACITY, || NOW)
}

fn floor(after: Mark, value: u64) -> Append {
    let body = Body::Floor(Floor {
        kind: Kind::Session,
        value,
    });
    let id = OperationId::new(&value.to_be_bytes()).expect("eight bytes identify the operation");
    after
        .next(&id, &body, Limits::default())
        .expect("a session floor fits the journal limits")
}

/// A crash in the middle of a write leaves a torn frame at the end of a file: here a complete length with a wrong
/// checksum. The next start drops it, and serves the commit and the synced journal entry before it.
#[test]
fn a_start_after_a_torn_write_serves_the_durable_state() {
    let root = scratch("torn");
    let key = Kind::Session.key(b"s-1").unwrap();
    let first = floor(Mark::EMPTY, 1);
    {
        let mut files = store(&root);
        let instance = ready(files.start(Instance(0))).unwrap();
        let commit = ready(files.commit(&write(&key, 1, b"record"), instance));
        assert_eq!(commit.unwrap(), Commit::Accepted);
        assert_eq!(ready(files.append(&first, instance)).unwrap(), JournalWrite::Accepted);
        assert_eq!(ready(files.sync(instance)).unwrap(), JournalWrite::Accepted);
    }
    let torn = [3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3];
    for file in [
        root.join("store").join(STORE_FILE),
        root.join("journal").join(JOURNAL_FILE),
    ] {
        let mut file = OpenOptions::new().append(true).open(file).unwrap();
        file.write_all(&torn).unwrap();
    }

    let mut files = store(&root);
    let current = ready(files.start(Instance(0))).unwrap();
    assert!(ready(Store::read(&mut files, &key)).unwrap().is_some());
    let entries = ready(Journal::read(&mut files, Sequence(0), NonZeroUsize::MAX)).unwrap();
    assert_eq!(entries, core::slice::from_ref(first.entry()));
    let next = ready(files.append(&floor(first.head(), 2), current));
    assert_eq!(next.unwrap(), JournalWrite::Accepted);
}

/// Two processes never write the files of one store.
#[test]
fn a_second_store_cannot_open_a_directory_in_use() {
    let root = scratch("lock");
    let mut first = store(&root);
    ready(first.start(Instance(0))).unwrap();
    assert_matches!(ready(store(&root).start(Instance(0))), Err(Error::Locked));
    let mut other = Files::new(root.join("other"), journal(&root), RETENTION, CAPACITY, || NOW);
    assert_matches!(ready(other.start(Instance(0))), Err(Error::Locked));
    drop(first);
    assert_eq!(ready(store(&root).start(Instance(0))).unwrap(), Instance(2));
}

#[test]
fn a_missing_or_empty_instance_cannot_reopen_existing_logs() {
    let root = scratch("instance");
    ready(store(&root).start(Instance(0))).unwrap();
    let instance = root.join("journal").join(INSTANCE_FILE);
    fs::remove_file(&instance).unwrap();
    assert_matches!(ready(store(&root).start(Instance(0))), Err(Error::Instance));
    fs::write(instance, []).unwrap();
    assert_matches!(ready(store(&root).start(Instance(0))), Err(Error::Instance));
}

/// The commits of many requests at one time share the syncs of the disk. Each one that got its answer is in the files.
#[test]
fn each_commit_of_many_requests_at_one_time_survives_a_restart() {
    let root = scratch("many");
    let mut files = store(&root);
    let instance = ready(files.start(Instance(0))).unwrap();
    let keys: Vec<_> = (0..800_u32)
        .map(|n| Kind::Session.key(&n.to_be_bytes()).unwrap())
        .collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .build()
        .unwrap();
    runtime.block_on(async {
        let commits = keys.iter().cloned().map(|key| {
            let mut files = files.clone();
            tokio::spawn(async move {
                let commit = files.commit(&write(&key, 1, b"record"), instance).await;
                (commit, Store::read(&mut files, &key).await)
            })
        });
        let commits: Vec<_> = commits.collect();
        for commit in commits {
            let (commit, record) = commit.await.unwrap();
            assert_eq!(commit.unwrap(), Commit::Accepted);
            assert!(record.unwrap().is_some());
        }
    });
    drop(files);
    let mut files = store(&root);
    ready(files.start(Instance(0))).unwrap();
    for key in &keys {
        assert!(ready(Store::read(&mut files, key)).unwrap().is_some());
    }
}

/// A store that runs for a long time keeps no space for the records that later writes replaced.
#[test]
fn the_log_drops_the_replaced_records_without_a_restart() {
    let root = scratch("garbage");
    let mut files = store(&root);
    let instance = ready(files.start(Instance(0))).unwrap();
    let key = Kind::Session.key(b"s-1").unwrap();
    let data = vec![7; 1 << 20];
    for version in 1..=70 {
        let commit = ready(files.commit(&write(&key, version, &data), instance)).unwrap();
        assert_eq!(commit, Commit::Accepted);
    }
    assert!(len(&root.join("store").join(STORE_FILE)) < 16 << 20);
    drop(files);
    let mut files = store(&root);
    ready(files.start(Instance(0))).unwrap();
    let record = ready(Store::read(&mut files, &key)).unwrap().unwrap();
    assert_eq!(*record.data, *data);
}

/// The store names persons, so no other user of the host can read it.
#[test]
fn only_the_user_of_the_program_can_open_the_files() {
    let root = scratch("private");
    ready(store(&root).start(Instance(0))).unwrap();
    for directory in [root.join("store"), root.join("journal")] {
        let files = fs::read_dir(&directory).unwrap().map(|file| file.unwrap().path());
        for path in files.chain([directory]) {
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{}", path.display());
        }
    }
}

/// A proposal that writes `data` at `key`, at `version` after the version before it.
fn write(key: &Key, version: u8, data: &[u8]) -> Proposal {
    const VALID: &str = "each identifier of the test is valid";
    let audit = Audit {
        actor: Principal::Human(Id::new("acme", "u-1").expect(VALID)),
        action: Id::new("acme.auth", "test").expect(VALID),
        time: NOW,
    };
    let operation = OperationId::new(&[key.as_bytes(), &[version]].concat()).expect("a short identity is valid");
    let mut proposal =
        Proposal::new(operation, audit, &Value::Null, Limits::default()).expect("a null request has a form");
    let at = |version| AuthorityVersion::new(Id::new("acme", "auth").expect(VALID), &[version]).expect(VALID);
    let previous = version.checked_sub(1).filter(|previous| *previous > 0).map(at);
    proposal
        .write(key.clone(), previous.as_ref(), at(version), None, data.into())
        .expect("a proposal takes its first write");
    proposal
}

//! The conformance suite of the storage contract: the cases that a storage binding passes before an application uses
//! it.
//!
//! The suite is backend-neutral. It checks the primitives of a binding ([`Store`] and [`Journal`]), then runs the
//! commit driver of the core ([`Driver`]) on them. A binding author implements [`Subject`]: the primitives, and the
//! controls of a test, such as a fault at a primitive or a snapshot. [`run`] then runs each [`Case`] on a new binding,
//! and its [`Report`] names each case that failed and each case that the declaration of the binding did not select.
//! Any binding that passes conforms.
//!
//! The suite reads the declaration of each binding. A case that injects a fault runs only for a binding that declares
//! [`CrashInjection::Supported`]. A binding without crash injection carries its own durability evidence. A case that
//! needs the restore journal runs only for a binding that declares [`Restore::Journal`].
//!
//! The suite is asynchronous, so the executor of the binding runs it. The futures of the memory binding are ready at
//! their first poll, so one poll runs the suite on it:
//!
//! A debug build of the suite takes about 1.1 MiB of stack (measured on aarch64), more than the 1 MiB of the main
//! thread of a Windows program. Run it on a thread with 2 MiB, as a test thread has:
//!
//! ```
//! use core::pin::pin;
//! use core::task::{Context, Poll, Waker};
//! use std::thread;
//!
//! use rsauthnz_conformance::memory::{Memory, Schedule};
//! use rsauthnz_conformance::suite;
//!
//! let run = thread::Builder::new().stack_size(2 << 20).spawn(|| {
//!     let mut suite = pin!(suite::run(|| Memory::new(Schedule::None)));
//!     let Poll::Ready(report) = suite.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
//!         unreachable!("the memory binding does no I/O");
//!     };
//!     report
//! })?;
//! let report = run.join().expect("the suite ran to its end");
//! assert!(report.failures.is_empty(), "{report}");
//! assert!(report.skipped.is_empty(), "{report}");
//! # Ok::<(), std::io::Error>(())
//! ```

mod bootstrap;
mod cases;
mod export;

pub use export::{Move, moves};

use core::fmt;
use core::future::poll_fn;
use core::mem;
use core::num::NonZeroUsize;
use core::ops::RangeBounds;
use core::pin::pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Poll;
use core::time::Duration;
use std::collections::BTreeMap;

use rscrypto::ChaCha20Rng;

use rsauthnz::cbor::Value;
use rsauthnz::id::{Authority, AuthorityVersion, Human, Id, Principal};
use rsauthnz::limits::Limits;
use rsauthnz::store::driver::{self, Answer, Driver, Effect, Lookup, Output, Plan, Status, Ticket, execute};
use rsauthnz::store::journal::{Anchor, History, Mark, Role};
use rsauthnz::store::{
    CrashInjection, Declaration, Journal, Kind, Profile, Record, Restore, Sequence, Store, audit_record,
};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Audit, Dependency, Effect as Call, Intent, Key, Operation, OperationId, Outcome, Proposal};

/// The most effects of one run of the driver until it waits. A run of a case needs far fewer, so more effects show a
/// binding that does not end a step, for example an expiry that always reports a full page.
const EFFECTS_MAX: usize = 10_000;

/// The limits of each driver of the suite: the default limits, with the most dependencies whose largest commit fits the
/// commit bounds of `declaration` ([`driver::commit_items_min`], [`driver::commit_bytes_min`]).
fn limits(declaration: &Declaration) -> Limits {
    let mut limits = Limits::default();
    let fits = |limits: Limits| {
        driver::commit_items_min(limits, declaration) <= declaration.commit_items_max
            && driver::commit_bytes_min(limits, declaration) <= declaration.commit_bytes_max
    };
    while limits.dependencies > 0 && !fits(limits) {
        limits.dependencies -= 1;
    }
    limits
}

/// A binding under test: the primitives of the storage contract, and the controls of a test.
///
/// The clones of a subject are handles of one binding, so each concurrent caller takes its own clone. Each control
/// acts on the binding of all its clones. A binding that declares [`Restore::Unsupported`] has no journal: its
/// [`Journal`] methods can fail, because the suite and the driver do not call them.
pub trait Subject: Store + Journal + Clone {
    /// The state of the store that a snapshot keeps.
    type Snapshot;

    /// Gives `fault` to the next call of its primitive: a commit, an append, or a sync. The suite injects a fault only
    /// into a binding that declares [`CrashInjection::Supported`].
    fn inject(&self, fault: Fault);

    /// The loss of the process. The store loses what [`Declaration::crash_loss`] states, and the journal keeps each
    /// entry whose sync returned. The binding serves again after a start.
    fn restart(&self);

    /// A snapshot of the state of the store. The suite takes snapshots only of a binding that declares
    /// [`Restore::Journal`].
    fn snapshot(&self) -> Self::Snapshot;

    /// Installs `snapshot` under a fresh instance. Exclude old writes at both destinations before installation.
    /// The journal keeps its durable entries and drops each append after the last sync.
    /// The suite restores only a binding that declares [`Restore::Journal`].
    fn restore(&self, snapshot: &Self::Snapshot);

    /// Removes the durable entries of the journal with a sequence in `sequences`: the loss of entries in the failure
    /// domain of the journal. A later append does not get the sequence of a removed entry. The suite removes entries
    /// only of a binding that declares [`Restore::Journal`].
    fn lose(&self, sequences: impl RangeBounds<Sequence>);

    /// Sets the clock of the binding, which each commit with a deadline reads in its atomic step ([`Store::commit`]):
    /// each reading gives `now` until the next call. A binding for production reads the system clock with its bound,
    /// and its subject gives the controlled clock of the suite in place of it. A binding with a clock record
    /// ([`Clock::Record`](rsauthnz::store::Clock::Record)) sets the record to the latest time of `now`, or past each
    /// deadline for a reading with no bound, also when that lowers it. The suite sets the clock of each case to the
    /// fixed time of the case.
    fn set_clock(&self, now: Reading);
}

/// A fault that the suite gives to one primitive of a binding with [`Subject::inject`]. Each fault is a crash: after
/// it, each primitive except [`Store::start`] gives an error until the next start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fault {
    /// The binding crashes before a commit, so the commit writes nothing and gives an error.
    CrashBeforeCommit,
    /// A commit writes everything, but its response is lost: the commit gives an error.
    LostResponse,
    /// The binding crashes after the journal accepts an append, before a sync. The crash loses the append.
    CrashAfterAppend,
    /// A sync fails and gives an error, and no append since the last sync becomes durable.
    FailedSync,
}

/// A case of the suite. Its documentation states the contract that it checks, and the properties of the
/// authority-restore design model that the contract keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Case {
    /// A commit writes its changes, its intents, its audit record, and its outcome record together, and a second
    /// submission gets the outcome record. It also writes a record at the version that the record has, as an upgrade does.
    Commit,
    /// A commit conflicts and writes nothing when a dependency of each kind does not hold: a policy version, a record
    /// version, or an absence. A commit whose dependencies hold commits.
    DependencyConflict,
    /// A commit with a deadline reads the clock of the binding in its atomic step ([`Store::commit`]). A deadline after
    /// the latest time of the reading commits. A deadline at that latest time, or a reading with no bound, gives
    /// [`Commit::Expired`](rsauthnz::store::Commit::Expired) and writes nothing. A second submission of a commit that landed gets its outcome record,
    /// also after its deadline.
    Deadline,
    /// A raise of the clock ([`Store::raise_clock`]) of a binding with a clock record
    /// ([`Clock::Record`](rsauthnz::store::Clock::Record)) moves the record forward and never back. A commit and a
    /// replay insert whose deadline is at or before the record refuse and write nothing, and one after it lands. A raise
    /// changes no deadline of a binding with a clock in its step ([`Clock::Step`](rsauthnz::store::Clock::Step)).
    /// Model: `models/store-clock`.
    Clock,
    /// A replay insert ([`Store::insert_replay`]) writes its record with its end once, and a second insert of the key
    /// finds it. After expiry removed the record, an insert whose deadline the clock of the binding passed refuses:
    /// a late insert never accepts a signature twice. After a start, an insert refuses until the replay floor of the
    /// new instance exists.
    ReplayInsert,
    /// A replay insert refuses with [`Inserted::Full`](rsauthnz::store::Inserted::Full) past the share of its key, and
    /// past the bound of its shard ([`Capacity::shard_max`](rsauthnz::store::Capacity::shard_max)), while another share
    /// still has room. With more than one shard, an insert in another shard still lands. Declare a small capacity for
    /// the suite: the case inserts each record of one shard.
    ReplayCapacity,
    /// When a new record of an insert or a commit does not fit, the step first removes the ended record with the
    /// earliest end of its share when the share is full, else of its shard ([`rsauthnz::store::reclaim`]), and the new record
    /// lands. It removes no record of another share for a full share, no live record, and nothing for an insert that
    /// refuses at its deadline. A share and a shard of live records stay full, and a commit that does not fit writes
    /// nothing. The removed signature never lands again. Declare a small capacity for the suite: the case fills one
    /// shard twice. Model: `models/store-clock` (`Reclaim`).
    ReplayReclaim,
    /// Two concurrent consumptions of one value give one commit and one conflict. Properties: `OneUse`, `PendExact`.
    ConcurrentConsumption,
    /// Two accounts link one issuer-subject pair of a provider at one time
    /// ([`RelyingParty::link`](rsauthnz::passkey::RelyingParty::link)). Each link consumes its own login transaction,
    /// reads the absence of the pair record and of its account link, and writes both. One commits, and the other
    /// conflicts, so the pair names one account. The absence of the pair record is the uniqueness condition of a link.
    ProviderLink,
    /// The charge of a budget ([`rsauthnz::grant::Budget`]) commits in one step: it reads the replay floor at its
    /// version and the window record at its version or absence, writes the new sum, and ends at the end of the window.
    /// Two concurrent charges of one window give one commit and one conflict. Two concurrent charges of two windows,
    /// which read the same floor, both commit. A charge after the end of its window by the clock of the binding refuses
    /// and writes nothing. Property: `BudgetHolds` of the `grant-approval` model.
    BudgetCharge,
    /// The hold of a budget ([`rsauthnz::grant::hold`]) and its index entry, in the shapes that the core writes. Two
    /// concurrent holds of the last units of one window give one commit and one conflict, so an open hold counts. A
    /// range read of the entries of one grant, of one owner, and of the site gives only the open holds there, as an
    /// acknowledgement reads them ([`rsauthnz::grant::Ack`]). A settlement ends the entry of its hold and gives its record
    /// an end, and expiry then removes that record and no open hold. Properties: `BudgetHolds` and `AckHolds` of the
    /// `grant-approval` model.
    Holds,
    /// A grant change and a revocation of the grant race. The revocation writes the revocation record, and the change
    /// reads its absence, so only the check of that absence refuses the later one. Snapshot isolation permits this
    /// write skew.
    AbsenceRace,
    /// A stale expiry pass stops. A read of candidates gives at most its limit of eligible records of its kind. A
    /// removal keeps a candidate that a commit extended after its selection, as a lagging index gives it.
    Expiry,
    /// A range read gives the records of its prefix after its key, in key order, up to its limit. It gives no record of
    /// another prefix, such as the administrator binding of another authority. A range of each prefix that the core reads
    /// ([`Kind::prefix_bytes`]) gives the records of that prefix alone. A range of a whole kind, which an upgrade and an
    /// authority export read, gives the records of each such prefix.
    Range,
    /// The largest commit that the limits of the suite admit lands in one atomic step at the commit bound of the
    /// binding ([`driver::commit_items_min`]): each dependency of a proposal, the dead-version record of each change of
    /// a binding with a journal, the owner turns, each intent, the audit record, and the outcome record. The suite takes
    /// the default limits with the most dependencies whose largest commit fits the declaration.
    CommitSize,
    /// A commit with the instance number of an earlier start refuses after a start, after a restart, and after a
    /// restore: the delayed commit of an abandoned history. Between a restore and the next start, a commit with the
    /// instance number at the snapshot, or of a start after it, refuses too. A join ([`Store::instance`]) installs
    /// no instance, so a driver of the open instance keeps committing when a peer joins. An activation fences the
    /// commits and the journal appends of each driver of the earlier instance. The driver then joins the later instance,
    /// and its commit conflicts there when the activation is a restore. Property: `NoStaleCommit`.
    Fencing,
    /// Two drivers on the clones of one binding: the second one joins with no fence, and a restart of either one
    /// leaves the other committing. Two removals of the two sign-in methods of one account race: the removal that
    /// holds the owner turn commits, the other one conflicts, and its retry refuses at the last sign-in method.
    /// Properties: `KeepsSignIn`, `Responsive`.
    Servers,
    /// Two writers can extend one predecessor only once. An old instance cannot append or confirm a sync.
    JournalFence,
    /// The audit log ([`Kind::Audit`]) has the order of the commits. The audit record of a commit comes after each one
    /// that landed before, also after a start, and a start gives an instance number above the one of its source
    /// ([`Store::start`]). Two concurrent commits with no common record both land. A read after a cursor
    /// ([`rsauthnz::store::settled`]) gives each later record. Expiry removes the log from its start, and
    /// keeps the last ended record until the next one ends. A cursor whose record it removed gets a gap. Model:
    /// `models/audit-order`.
    AuditLog,
    /// Audit and outcome records last through the audit time plus their [`Declaration::retention`], rounded up by at most
    /// one second.
    /// A status read before the commit leaves it open. After expiry, the credential still exists and its outcome is unknown.
    Retention,
    /// A commit whose response is lost landed: after the next start, its outcome record and its audit are readable.
    /// A commit that crashes before it lands writes nothing. Property: `MissingOutcomeUnknown`.
    LostResponse,
    /// A failed sync returns its failure and stops the binding. No retried sync serves before a start, and no append
    /// since the last sync is durable.
    FailedSync,
    /// After the loss of the process, the store keeps what its declaration states, and the driver serves again. A
    /// store that loses everything gets its anchors back from the journal. Property: `Recovers`.
    Restart,
    /// A crash at each commit point of the model gives the model's outcome after the next start: no entry, a void, or
    /// the creation entry. A lookup or an anchor change of the owner is answered only after the creation entry is
    /// durable. Properties: `Recovers`, `AnchorKept`.
    CrashPoints,
    /// A commit that returned its refusal leaves no entry that applies at a restore. After a crash between the
    /// refusal and its void, the outcome is unknown. Properties: `AnchorKept`, `RefusalHolds`.
    RefusalVoid,
    /// A restore from an old snapshot applies the journal: no unlinked passkey, replaced grant revision, or revoked
    /// one-use value is valid again. Replay waits through the final journal sync.
    /// A missing outcome remains unknown. Properties: `NothingEndedValid`, `MissingOutcomeUnknown`.
    RestoreJournal,
    /// A restore raises each allocation floor above each released value, also from a snapshot of an abandoned
    /// history. Property: `NoCounterReuse`.
    RestoreFloors,
    /// A restore refuses a journal that has a gap or that does not reach back to the mark of the snapshot.
    RestoreRefusal,
    /// A restore keeps each anchor created after the snapshot that an acknowledged commit saw, and adds no anchor
    /// whose commit did not land. Properties: `AnchorKept`, `AccountKeepsAnchorP`, `NoUncommittedAnchor`.
    RestoreAnchors,
    /// A restore completes an in-doubt bootstrap, recovery, invitation activation, and enrollment once, before it
    /// serves, also after a crash during the completions. Properties: `AccountKeepsAnchorP`, `AdminKeptP`,
    /// `NoDoubtServing`, `OneUse`.
    RestoreCompletions,
    /// After a restore, each pending sign-in challenge, approval, session, and short secret of an agent of the snapshot
    /// refuses, also one that a commit ended after the snapshot with no journal entry. An ordinary start finishes
    /// interrupted cleanup. Fresh challenges survive a delayed worker and the next start.
    RestoreEnds,
    /// A lost journal needs explicit replacement. An older backup refuses, a new one restores, and no driver
    /// identity repeats. A replacement keeps each revocation of the store and ends each session.
    ReplaceJournal,
    /// A normal start after a restore voids no entry that the restore applied. Property: `NothingEndedValid`.
    StartAfterRestore,
    /// The local authority ([`rsauthnz::local`]) on the binding: a bootstrap value of one authority refuses at another,
    /// and after its end. Two concurrent uses of one value give one commit and one conflict or refusal, and a used
    /// value refuses. A remote call is admitted only for a live administrator binding. An owner re-bootstrap gives a
    /// new administrator, which ends the earlier binding with an unlink, and the last binding stays. The report gives
    /// each issue and each consumption. Properties: `OneUse`, `OneBootValid`, `AdminKeptP`.
    Bootstrap,
    /// An owner re-bootstrap of the local authority ends the earlier bootstrap value. A restore from a snapshot before it
    /// does not make the ended value valid again, and loses the new value. A lookup of a lost re-bootstrap shows its
    /// commit and no value, and the next issue ends that value. A restore completes an in-doubt bootstrap only when
    /// the snapshot holds its value and no re-bootstrap ended it, and the client of a completed bootstrap proves the
    /// possession of its key. After a restore, the report gives the live binding of an issue after the snapshot, and
    /// that administrator unlinks an earlier one. Properties: `OneBootValid`, `NothingEndedValid`, `AdminKeptP`.
    Rebootstrap,
}

impl Case {
    /// Each case, in the order of [`run`].
    pub const ALL: [Self; 35] = [
        Self::Commit,
        Self::DependencyConflict,
        Self::Deadline,
        Self::Clock,
        Self::ReplayInsert,
        Self::ReplayCapacity,
        Self::ReplayReclaim,
        Self::ConcurrentConsumption,
        Self::ProviderLink,
        Self::BudgetCharge,
        Self::Holds,
        Self::AbsenceRace,
        Self::Expiry,
        Self::Range,
        Self::CommitSize,
        Self::Fencing,
        Self::Servers,
        Self::JournalFence,
        Self::AuditLog,
        Self::Retention,
        Self::LostResponse,
        Self::FailedSync,
        Self::Restart,
        Self::CrashPoints,
        Self::RefusalVoid,
        Self::RestoreJournal,
        Self::RestoreFloors,
        Self::RestoreRefusal,
        Self::RestoreAnchors,
        Self::RestoreCompletions,
        Self::RestoreEnds,
        Self::ReplaceJournal,
        Self::StartAfterRestore,
        Self::Bootstrap,
        Self::Rebootstrap,
    ];

    /// Whether the case runs for a binding with `declaration`.
    fn selected(self, declaration: &Declaration) -> bool {
        let (crash, journal) = (crashes(declaration), journaled(declaration));
        match self {
            Self::Commit
            | Self::DependencyConflict
            | Self::Deadline
            | Self::Clock
            | Self::ReplayInsert
            | Self::ReplayCapacity
            | Self::ReplayReclaim
            | Self::ConcurrentConsumption
            | Self::ProviderLink
            | Self::BudgetCharge
            | Self::Holds
            | Self::AbsenceRace
            | Self::Expiry
            | Self::Range
            | Self::CommitSize
            | Self::Fencing
            | Self::Servers
            | Self::AuditLog
            | Self::Retention
            | Self::Restart
            | Self::Bootstrap => true,
            Self::LostResponse => crash,
            Self::JournalFence
            | Self::RefusalVoid
            | Self::RestoreJournal
            | Self::RestoreFloors
            | Self::RestoreRefusal
            | Self::RestoreAnchors
            | Self::RestoreEnds
            | Self::ReplaceJournal
            | Self::StartAfterRestore
            | Self::Rebootstrap => journal,
            Self::FailedSync | Self::CrashPoints | Self::RestoreCompletions => crash && journal,
        }
    }

    async fn check<S: Subject>(self, make: &mut impl FnMut() -> S) -> Checked {
        match self {
            Self::Commit => cases::commit(make()).await,
            Self::DependencyConflict => cases::dependency_conflict(make()).await,
            Self::Deadline => cases::deadline(make()).await,
            Self::Clock => cases::clock(make()).await,
            Self::ReplayInsert => cases::replay_insert(make()).await,
            Self::ReplayCapacity => cases::replay_capacity(make()).await,
            Self::ReplayReclaim => cases::replay_reclaim(make).await,
            Self::ConcurrentConsumption => cases::concurrent_consumption(make()).await,
            Self::ProviderLink => cases::provider_link(make()).await,
            Self::BudgetCharge => cases::budget_charge(make()).await,
            Self::Holds => cases::hold(make()).await,
            Self::AbsenceRace => cases::absence_race(make()).await,
            Self::Expiry => cases::expiry(make()).await,
            Self::Range => cases::range(make).await,
            Self::CommitSize => cases::largest_commit(make()).await,
            Self::Fencing => cases::fencing(make()).await,
            Self::Servers => cases::servers(make()).await,
            Self::JournalFence => cases::journal_fence(make()).await,
            Self::AuditLog => cases::audit_log(make()).await,
            Self::Retention => cases::retention(make()).await,
            Self::LostResponse => cases::lost_response(make()).await,
            Self::FailedSync => cases::failed_sync(make()).await,
            Self::Restart => cases::restart(make()).await,
            Self::CrashPoints => cases::crash_points(make()).await,
            Self::RefusalVoid => cases::refusal_void(make()).await,
            Self::RestoreJournal => cases::restore_journal(make()).await,
            Self::RestoreFloors => cases::restore_floors(make()).await,
            Self::RestoreRefusal => cases::restore_refusal(make).await,
            Self::RestoreAnchors => cases::restore_anchors(make()).await,
            Self::RestoreCompletions => cases::restore_completions(make()).await,
            Self::RestoreEnds => cases::restore_ends(make()).await,
            Self::ReplaceJournal => cases::replace_journal(make).await,
            Self::StartAfterRestore => cases::start_after_restore(make()).await,
            Self::Bootstrap => bootstrap::bootstrap(make).await,
            Self::Rebootstrap => bootstrap::rebootstrap(make()).await,
        }
    }
}

impl fmt::Display for Case {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// A case that failed, and the check that failed in it: a [`Case`] of [`run`], or a [`Move`] of [`moves`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure<C = Case> {
    /// The case.
    pub case: C,
    /// What the binding did that the contract does not permit.
    pub detail: String,
}

impl<C: fmt::Debug> fmt::Display for Failure<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the case {:?} failed: {}", self.case, self.detail)
    }
}

/// The result of [`run`], or of [`moves`]. The binding conforms when no case failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report<C = Case> {
    /// Each case that failed.
    pub failures: Vec<Failure<C>>,
    /// Each case that the declaration of the binding did not select: a crash case of a binding without crash
    /// injection, or a restore case of a binding without a journal.
    pub skipped: Vec<C>,
}

impl<C> Default for Report<C> {
    fn default() -> Self {
        Self {
            failures: Vec::new(),
            skipped: Vec::new(),
        }
    }
}

impl<C: fmt::Debug> fmt::Display for Report<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for failure in &self.failures {
            writeln!(f, "{failure}")?;
        }
        for case in &self.skipped {
            writeln!(f, "the declaration of the binding does not select the case {case:?}")?;
        }
        Ok(())
    }
}

/// Runs each case on a new binding from `make`, after a check of the declaration with [`Profile::new`]. `make` gives a
/// binding with an empty store and an empty journal, which no other caller uses: one for the declaration, and one for
/// each case.
pub async fn run<S: Subject>(mut make: impl FnMut() -> S) -> Report {
    let declaration = make().declaration();
    let profile = Profile::new(declaration.clone());
    let mut report = Report::default();
    let mut make = || {
        let binding = make();
        binding.set_clock(now());
        binding
    };
    for case in Case::ALL {
        if !case.selected(&declaration) {
            report.skipped.push(case);
            continue;
        }
        let checked = match &profile {
            Ok(_) => case.check(&mut make).await,
            Err(error) => Err(format!("the profile refuses the declaration: {error}")),
        };
        if let Err(detail) = checked {
            report.failures.push(Failure { case, detail });
        }
    }
    report
}

/// Whether a binding with `declaration` takes injected faults.
fn crashes(declaration: &Declaration) -> bool {
    declaration.crash_injection == CrashInjection::Supported
}

/// Whether a binding with `declaration` keeps a restore journal.
const fn journaled(declaration: &Declaration) -> bool {
    matches!(declaration.restore, Restore::Journal { .. })
}

/// The result of a check: `Err` with what failed.
type Checked = Result<(), String>;

/// `Ok` when `holds`, else `Err` with `detail`.
fn ensure(holds: bool, detail: &str) -> Checked {
    holds.ok_or_else(|| detail.to_owned())
}

/// The detail of a primitive that failed with no fault.
fn failed<E: fmt::Display>(primitive: &'static str) -> impl FnOnce(E) -> String {
    move |error| format!("{primitive} failed with no fault: {error}")
}

/// The most entries, intents, or records of one read of the suite.
const PAGE: NonZeroUsize = driver::PAGE;

/// The bytes of each record that the suite writes.
const DATA: &[u8] = b"record";

/// The end of each pending ceremony and short-lived value that the suite writes: after [`now`].
const LATER: Duration = Duration::from_secs(2_000);

/// The reading of each decision of the suite.
fn now() -> Reading {
    Reading::new(
        Duration::from_secs(1_000),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

/// The authority of the suite: the owner of each version.
fn authority() -> Id<Authority> {
    Id::new("acme", "auth").expect("the authority of the suite is a valid identifier")
}

fn account(name: &str) -> Id<Human> {
    Id::new("acme", name).expect("each account of the suite is a valid identifier")
}

fn sign_in(name: &str) -> Role {
    Role::SignIn(account(name))
}

/// The version `n` of the authority, which compares in the order of `n`.
fn version(n: u64) -> AuthorityVersion {
    AuthorityVersion::new(authority(), &n.to_be_bytes()).expect("a coordinate of eight bytes is valid")
}

fn key(kind: Kind, id: &str) -> Key {
    kind.key(id.as_bytes())
        .expect("each record of the suite has a short key")
}

fn op(name: &str) -> OperationId {
    OperationId::new(name.as_bytes()).expect("each operation of the suite has a short identity")
}

/// The anchor that [`Build::writes`] of `key` creates.
fn anchor(key: &Key, role: Role) -> Anchor {
    Anchor {
        key: key.clone(),
        role,
        version: version(1),
        end: None,
        data: DATA.into(),
    }
}

/// The plan of a proposal: the anchors that the store holds of its owners, the writes that replace a dead version,
/// and each anchor that it creates.
fn plan(held: &[Anchor], replaced: &[&Key], anchors: &[(&Key, Role)]) -> Plan {
    Plan {
        held: held.to_vec(),
        replaced: replaced.iter().map(|key| (*key).clone()).collect(),
        anchors: anchors
            .iter()
            .map(|(key, role)| ((*key).clone(), role.clone()))
            .collect(),
    }
}

/// The audit record of the operation `id` in the audit log of `binding`.
async fn audit_of<S: Subject>(binding: &mut S, id: &OperationId) -> Result<Option<(Key, Record)>, String> {
    let log = export::records(binding, &key(Kind::Audit, "")).await?;
    // The position is 17 bytes.
    Ok(log
        .into_iter()
        .find(|(key, _)| key.as_bytes().get(17..) == Some(id.as_bytes())))
}

/// The proposal of an operation of the suite, built one read and change after the other. Each version is a version of
/// [`version`].
struct Build(Proposal);

impl Build {
    fn new(name: &str) -> Self {
        Self::at(name, now())
    }

    /// The operation `name` with the audit time `time`.
    fn at(name: &str, time: Reading) -> Self {
        let audit = Audit {
            actor: Principal::Human(account("u-1")),
            action: Id::new("acme.auth", "suite").expect("the action of the suite is a valid identifier"),
            time,
        };
        Self(Proposal::new(op(name), audit, &Value::Null, Limits::default()).expect("a null request has a form"))
    }

    fn read(mut self, dependency: Dependency) -> Self {
        self.0
            .read(dependency)
            .expect("a proposal of the suite reads each record once, within the limits");
        self
    }

    /// Commits only before `deadline` ([`Proposal::until`]).
    fn until(mut self, deadline: Duration) -> Self {
        self.0.until(deadline);
        self
    }

    /// Reads the policy at version `at`.
    fn policy(self, at: u64) -> Self {
        self.read(Dependency::Policy(version(at)))
    }

    /// Reads the record `key` at version `at`.
    fn reads(self, key: &Key, at: u64) -> Self {
        self.read(Dependency::Version(key.clone(), version(at)))
    }

    /// Reads the absence of the record `key`.
    fn lacks(self, key: &Key) -> Self {
        self.read(Dependency::Absent(key.clone()))
    }

    /// Reads the record `key` at version `at`, and ends it.
    fn ends(mut self, key: &Key, at: u64) -> Self {
        self.0
            .end(key.clone(), version(at))
            .expect("a proposal of the suite changes each record once");
        self
    }

    /// Reads the record `key` at version `from`, or its absence, and writes it at version `to` with `end`.
    fn write(mut self, key: &Key, from: Option<u64>, to: u64, end: Option<Duration>) -> Self {
        let from = from.map(version);
        self.0
            .write(key.clone(), from.as_ref(), version(to), end, DATA.into())
            .expect("a proposal of the suite changes each record once, to a later version");
        self
    }

    /// Reads the absence of the record `key`, and writes it at version `at` with `end`.
    fn writes_until(self, key: &Key, at: u64, end: Option<Duration>) -> Self {
        self.write(key, None, at, end)
    }

    /// Reads the absence of the record `key`, and writes it at version `at` with no end.
    fn writes(self, key: &Key, at: u64) -> Self {
        self.write(key, None, at, None)
    }

    /// Reads the record `key` at version `from`, and writes it at version `to`.
    fn replaces(self, key: &Key, from: u64, to: u64) -> Self {
        self.write(key, Some(from), to, None)
    }

    /// Adds an intent of a notification.
    fn intends(mut self) -> Self {
        self.0
            .intend(Intent::new(Call::Notification, (*b"notify").into()))
            .expect("a proposal of the suite has one intent");
        self
    }

    fn done(self) -> Proposal {
        self.0
    }
}

/// The seed of each case that runs the driver: one commit of the records that the cases read.
///
/// - Accounts `a1`, `a2`, and `a4` with the passkeys `a1p`, `a1q`, `a2p`, and `a4p`, and the recovery value `a2c` of
///   `a2`. Each one is an anchor with its creation entry.
/// - The registration ceremonies `reg-1` and `reg-4`, the invitation `inv-1`, the bootstrap value `b-1`, the sign-in
///   challenge `ch-1`, the approval `ap-1`, the session `s-1`, and the short secret `as-1` of an agent. Each one, except
///   the bootstrap value, ends at [`LATER`].
/// - The grant `g-1`.
///
/// Each record is at version 1.
fn seed() -> (Proposal, Plan) {
    let mut build = Build::new("seed");
    let mut anchors = Vec::new();
    for (id, owner) in [("a1p", "a1"), ("a1q", "a1"), ("a2p", "a2"), ("a4p", "a4")] {
        let passkey = key(Kind::Credential, id);
        build = build.writes(&passkey, 1);
        anchors.push((passkey, sign_in(owner)));
    }
    let recovery = key(Kind::Recovery, "a2c");
    build = build.writes(&recovery, 1);
    anchors.push((recovery, Role::Recovery(account("a2"))));
    for (kind, id) in [
        (Kind::Registration, "reg-1"),
        (Kind::Registration, "reg-4"),
        (Kind::Invitation, "inv-1"),
        (Kind::SignIn, "ch-1"),
        (Kind::Approval, "ap-1"),
        (Kind::Session, "s-1"),
        (Kind::AgentSecret, "as-1"),
    ] {
        build = build.writes_until(&key(kind, id), 1, Some(LATER));
    }
    for (kind, id) in [(Kind::Bootstrap, "b-1"), (Kind::Grant, "g-1")] {
        build = build.writes(&key(kind, id), 1);
    }
    let plan = Plan {
        anchors,
        ..Plan::default()
    };
    (build.done(), plan)
}

/// The outputs of `first` and `second`, which run at the same time: each poll polls each one that is not ready.
async fn both<A: Future, B: Future>(first: A, second: B) -> (A::Output, B::Output) {
    let (mut first, mut second) = (pin!(first), pin!(second));
    let (mut a, mut b) = (Poll::Pending, Poll::Pending);
    poll_fn(|context| {
        if a.is_pending() {
            a = first.as_mut().poll(context);
        }
        if b.is_pending() {
            b = second.as_mut().poll(context);
        }
        match (mem::replace(&mut a, Poll::Pending), mem::replace(&mut b, Poll::Pending)) {
            (Poll::Ready(a), Poll::Ready(b)) => Poll::Ready((a, b)),
            (pending_a, pending_b) => {
                a = pending_a;
                b = pending_b;
                Poll::Pending
            }
        }
    })
    .await
}

/// Whether `effect` is the commit of `operation`.
fn commit_of(effect: &Effect<'_>, operation: &OperationId) -> bool {
    matches!(effect, Effect::Commit(proposal, _) if proposal.operation().id == *operation)
}

/// A hook that gives `fault` to the first effect that `at` matches.
fn once(mut at: impl FnMut(&Effect<'_>) -> bool, fault: Fault) -> impl FnMut(&Effect<'_>) -> Option<Fault> {
    let mut done = false;
    move |effect| {
        let hit = !done && at(effect);
        done |= hit;
        hit.then_some(fault)
    }
}

/// A hook that gives `fault` to the commit of `operation`.
fn at_commit(operation: &str, fault: Fault) -> impl FnMut(&Effect<'_>) -> Option<Fault> {
    let operation = op(operation);
    once(move |effect| commit_of(effect, &operation), fault)
}

/// A hook that gives `fault` to the first effect after the commit of `operation` that `at` matches.
fn after_commit(
    operation: &str,
    mut at: impl FnMut(&Effect<'_>) -> bool,
    fault: Fault,
) -> impl FnMut(&Effect<'_>) -> Option<Fault> {
    let operation = op(operation);
    let mut seen = false;
    once(
        move |effect| {
            let hit = seen && at(effect);
            seen |= commit_of(effect, &operation);
            hit
        },
        fault,
    )
}

/// What a run does with the next effect.
enum Next {
    /// Execute it, after the fault, if any.
    Run(Option<Fault>),
    /// Stop before it.
    Stop,
}

/// A random generator with a seed that no earlier call gave, so the drivers of one binding have different identities.
fn random() -> ChaCha20Rng {
    static RUNS: AtomicU64 = AtomicU64::new(0);
    let mut seed = [0; 32];
    seed[..8].copy_from_slice(&RUNS.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    ChaCha20Rng::from_seed(seed)
}

/// A driver on a binding: the harness of each case that runs the driver.
struct Run<S> {
    binding: S,
    driver: Driver,
    /// The last error of a primitive.
    failed: String,
    /// The audit record of the commit of each operation, as the driver gave it to the binding with the guards of its
    /// owner turns.
    audits: BTreeMap<OperationId, Vec<u8>>,
}

impl<S: Subject> Run<S> {
    /// An independent driver before its first start or restore.
    fn new(binding: S) -> Result<Self, String> {
        let profile = Profile::new(binding.declaration())
            .map_err(|error| format!("the profile refuses the declaration: {error}"))?;
        let driver = Driver::new(profile, limits(&binding.declaration()), &mut random())
            .map_err(|error| format!("the driver refuses the binding: {error}"))?;
        Ok(Self {
            binding,
            driver,
            failed: String::new(),
            audits: BTreeMap::new(),
        })
    }

    /// A driver that started on `binding`.
    async fn started(binding: S) -> Result<Self, String> {
        let mut run = Self::new(binding)?;
        run.start().await?;
        Ok(run)
    }

    /// A driver that started on `binding` and committed the records of [`seed`].
    async fn seeded(binding: S) -> Result<Self, String> {
        let mut run = Self::started(binding).await?;
        let (proposal, plan) = seed();
        run.commit(proposal, plan, "the seed").await?;
        Ok(run)
    }

    /// Executes the next effect of the driver, after its fault, unless `next` stops before it. Gives `false` when the
    /// driver waits or `next` stops.
    async fn step(&mut self, next: &mut impl FnMut(&Effect<'_>) -> Next) -> Result<bool, String> {
        let Some(effect) = self.driver.effect() else {
            return Ok(false);
        };
        let Next::Run(fault) = next(&effect) else {
            return Ok(false);
        };
        if let Some(fault) = fault {
            self.binding.inject(fault);
        }
        if let Effect::Commit(proposal, _) = &effect {
            self.audits
                .insert(proposal.operation().id.clone(), audit_record(proposal));
        }
        let output = execute(&mut self.binding, effect).await.unwrap_or_else(|error| {
            self.failed = format!(" after \"{error}\"");
            Output::Failed
        });
        self.driver
            .give(output)
            .map_err(|error| format!("the driver refused an output of the binding: {error}"))?;
        Ok(true)
    }

    /// Executes the effects of the driver until it waits, or until `next` stops.
    async fn steps(&mut self, mut next: impl FnMut(&Effect<'_>) -> Next) -> Checked {
        for _ in 0..EFFECTS_MAX {
            if !self.step(&mut next).await? {
                return Ok(());
            }
        }
        Err(format!("the driver gave more than {EFFECTS_MAX} effects"))
    }

    /// Executes the effects until the driver waits. `hook` gives the fault of each effect.
    async fn drive(&mut self, mut hook: impl FnMut(&Effect<'_>) -> Option<Fault>) -> Checked {
        self.steps(|effect| Next::Run(hook(effect))).await
    }

    /// Executes the effects with no fault until the driver waits.
    async fn settle(&mut self) -> Checked {
        self.drive(|_| None).await
    }

    /// Executes the effects with no fault until the next one is the commit of `operation`.
    async fn until_commit(&mut self, operation: &str) -> Checked {
        let operation = op(operation);
        self.steps(|effect| {
            if commit_of(effect, &operation) {
                Next::Stop
            } else {
                Next::Run(None)
            }
        })
        .await
    }

    fn serving(&self) -> Checked {
        match self.driver.status() {
            Status::Serving => Ok(()),
            status => Err(format!("the driver does not serve: {status:?}{}", self.failed)),
        }
    }

    /// A start of the driver, which serves after it.
    async fn start(&mut self) -> Checked {
        self.driver.start(now());
        self.settle().await?;
        self.serving()
    }

    /// The restore of the driver on the current state of the store.
    async fn activate(&mut self) -> Checked {
        self.driver
            .restore(now())
            .map_err(|error| format!("the driver refused the restore: {error}"))?;
        self.settle().await
    }

    /// The restore of `snapshot`, which serves after it.
    async fn restore(&mut self, snapshot: &S::Snapshot) -> Checked {
        self.binding.restore(snapshot);
        self.activate().await?;
        self.serving()
    }

    /// Submits `proposal` with `plan`.
    fn submit(&mut self, proposal: Proposal, plan: Plan) -> Result<Ticket, String> {
        self.driver
            .submit(proposal, plan)
            .map_err(|error| format!("the driver refused a proposal of the suite: {error}"))
    }

    /// The outcome of the commit `ticket`, which ended. An accepted commit has its audit record.
    async fn outcome(&mut self, ticket: Ticket) -> Result<Outcome, String> {
        let outcome = match self.driver.take(ticket) {
            Some(Answer::Outcome(outcome)) => outcome,
            answer => return Err(format!("a commit has no outcome: {answer:?}")),
        };
        if let Outcome::Accepted(receipt) = &outcome
            && let Some(audit) = self.audits.get(receipt.operation())
        {
            let stored = audit_of(&mut self.binding, receipt.operation()).await?;
            ensure(
                stored.is_some_and(|(_, record)| *record.data == **audit),
                "an accepted commit has no audit record",
            )?;
        }
        Ok(outcome)
    }

    /// The commit of `proposal` with `plan`, which the driver accepts. `what` names the commit.
    async fn commit(&mut self, proposal: Proposal, plan: Plan, what: &str) -> Checked {
        let ticket = self.submit(proposal, plan)?;
        self.settle().await?;
        match self.outcome(ticket).await? {
            Outcome::Accepted(_) => Ok(()),
            outcome => Err(format!("{what} did not commit: {outcome:?}")),
        }
    }

    /// The lookup of `operation`, after each operation that waits.
    async fn lookup(&mut self, operation: &Operation) -> Result<Lookup, String> {
        let ticket = self
            .driver
            .lookup(operation.clone())
            .map_err(|error| format!("the driver refused a lookup: {error}"))?;
        self.settle().await?;
        match self.driver.take(ticket) {
            Some(Answer::Lookup(lookup)) => Ok(lookup),
            answer => Err(format!("a lookup has no result: {answer:?}")),
        }
    }

    async fn holds(&mut self, key: &Key) -> Result<bool, String> {
        Ok(Store::read(&mut self.binding, key)
            .await
            .map_err(failed("read"))?
            .is_some())
    }

    /// The durable journal, from its first entry.
    async fn history(&mut self) -> Result<History, String> {
        let mut history = History::new(Mark::EMPTY);
        for _ in 0..=driver::JOURNAL_ENTRIES_MAX / PAGE {
            let page = Journal::read(&mut self.binding, history.head().sequence, PAGE)
                .await
                .map_err(failed("read of the journal"))?;
            if page.is_empty() {
                return Ok(history);
            }
            history
                .extend(&page, Limits::default())
                .map_err(|error| format!("the journal refused: {error}"))?;
        }
        Err(format!(
            "the journal has more than {} entries",
            driver::JOURNAL_ENTRIES_MAX
        ))
    }
}

/// The key of the replay floor record of the driver.
fn replay_floor() -> Key {
    Kind::ReplayFloor.key(&[]).expect("a key of one byte is valid")
}

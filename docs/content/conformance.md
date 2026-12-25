# Run the conformance suite

The conformance suite checks that a storage binding keeps the [storage contract](storage.md). It checks the
primitives of the binding, then runs the commit driver of the core on them. A binding that passes each case that its
declaration selects conforms, and its author can state that it conforms.

The suite is `rsauthnz_conformance::suite`, in the workspace member `rsauthnz-conformance`. The crate is not published
yet.

## Run the suite

[Write a storage binding](storage-binding.md) gives each step of a new binding in detail.

1. Implement `rsauthnz::store::Store` for the binding. Also implement `rsauthnz::store::Journal`. A binding with no
   journal declares `Restore::Unsupported`, and its `Journal` methods can give an error: the suite and the driver do
   not call them.
2. Implement `suite::Subject`: the controls of a test ([Implement the test controls](#implement-the-test-controls)).
3. In a test, call `suite::run(make)` in the executor of the binding. `make` gives a new binding for each case, with
   an empty store and an empty journal that no other caller uses.
4. Check the `Report`. The binding conforms when `report.failures` is empty. `report.skipped` lists each case that the
   declaration does not select.

`suite::run` is an `async` function, and the core runs no executor. The futures of the
[memory binding](memory-binding.md) are ready at their first poll, so one poll runs the suite on it. A debug build of
the suite takes about 1.1 MiB of stack (measured on aarch64), more than the 1 MiB of the main thread of a Windows
program, so run it on a thread with 2 MiB, as a test thread has. This example is the rustdoc example of
`rsauthnz_conformance::suite`, and `cargo xtask test` runs it:

```rust
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::thread;

use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_conformance::suite;

let run = thread::Builder::new().stack_size(2 << 20).spawn(|| {
    let mut suite = pin!(suite::run(|| Memory::new(Schedule::None)));
    let Poll::Ready(report) = suite.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        unreachable!("the memory binding does no I/O");
    };
    report
})?;
let report = run.join().expect("the suite ran to its end");
assert!(report.failures.is_empty(), "{report}");
assert!(report.skipped.is_empty(), "{report}");
```

A failure names its case and the check that failed in it. For example, a binding whose commit checks an absence only
of a key that it writes gives:

```text
the case AbsenceRace failed: a grant change and a revocation that read the absence of each other's write both committed, or neither did
```

Before the cases, `Profile::new` checks the declaration. When the profile refuses it, each selected case fails with
the refusal.

## Implement the test controls

`Subject` extends `Store`, `Journal`, and `Clone`. The clones of a subject are handles of one binding. Concurrent cases
commit with two clones at the same time. Each control acts on the binding of all its clones.

| `Subject` item | Effect | The suite calls it |
| --- | --- | --- |
| `type Snapshot` | The state of the store that a snapshot keeps | — |
| `inject(fault)` | The next call of the primitive of `fault` takes the fault | Only when the declaration states `CrashInjection::Supported` |
| `restart()` | The loss of the process. The store loses what `Declaration::crash_loss` states, and the journal keeps each entry whose sync returned. The binding serves again after a start | For each binding |
| `snapshot()` | Gives a snapshot of the state of the store | Only when the declaration states `Restore::Journal` |
| `restore(&snapshot)` | Restores the state of the store under a fresh instance. The restore does not stop the binding: the store takes commits at once, as a restored database does, and refuses each commit of an earlier start. The journal keeps its durable entries, and loses each append after the last sync | Only when the declaration states `Restore::Journal` |
| `lose(sequences)` | Removes the durable journal entries with a sequence in the range. A later append does not get the sequence of a removed entry | Only when the declaration states `Restore::Journal` |
| `set_clock(now)` | Each commit reads `now` in place of the clock of the binding, until the next call. A binding for production reads the system clock with its bound. A binding with a clock record sets the record to the latest time of `now`, or past each deadline for a reading with no bound | For each case: the suite sets the fixed time of the case |

The fault is a `rsauthnz_conformance::suite::Fault`, one of four:

| `Fault` | Primitive | The binding gives | Durable state after it |
| --- | --- | --- | --- |
| `CrashBeforeCommit` | `Store::commit` | An error | The commit wrote nothing |
| `LostResponse` | `Store::commit` | An error | The commit landed |
| `CrashAfterAppend` | `Journal::append` | `JournalWrite::Accepted`. The next primitive gives an error | The append is lost |
| `FailedSync` | `Journal::sync` | An error | No append since the last sync is durable |

A fault is a crash. After it, each primitive except `Store::start` gives an error until the next start.

## Cases

The declaration selects the cases. A case that injects a fault needs `CrashInjection::Supported`, and a case that uses
the journal needs `Restore::Journal`. Each property names the rule exercised by that case. [Design models](design-models.md)

| `Case` | Contract | Needs | Properties |
| --- | --- | --- | --- |
| `Commit` | A commit writes its changes, its intents, its audit record, and its outcome record together. The [audit log](storage.md#read-the-audit-log) holds the audit record, and a second submission gets the outcome record | — | — |
| `DependencyConflict` | A commit conflicts and writes nothing when a policy version, a record version, or an absence does not hold. A commit whose dependencies hold commits | — | — |
| `Clock` | A raise of the clock record of a binding with `Clock::Record` moves it forward and never back. A commit and a replay insert whose deadline is at or before the record refuse and write nothing, and one after it lands. A raise changes no deadline of a binding with `Clock::Step` | — | The [store clock model](../../models/store-clock/README.md) |
| `ReplayInsert` | A replay insert writes its record with its end once, and a second insert of the key finds it. After expiry removed the record, an insert whose deadline the clock of the binding passed refuses, so a late insert never accepts a signature twice. After a start, an insert refuses until the replay floor of the new instance exists | — | `NoDoubleAccept` |
| `ReplayCapacity` | A replay insert refuses with `Inserted::Full` past the share of its key and past the bound of its shard, while another share still has room. With more than one shard, an insert in another shard still lands | — | — |
| `ReplayReclaim` | When a new replay record does not fit, the insert or the commit first removes the ended record with the earliest end of its share when the share is full, else of its shard (`store::reclaim`). It removes no record of another share for a full share, no live record, and nothing for an insert past its deadline. A share and a shard of live records stay full, and a commit that does not fit writes nothing | — | `Once` of the [store clock model](../../models/store-clock/README.md) |
| `Deadline` | A commit with a deadline reads the clock of the binding in its atomic step. A deadline after the latest time of the reading commits. A deadline at that latest time, or a reading with no bound, gives `Commit::Expired` and writes nothing. A second submission of a commit that landed gets its outcome record, also after its deadline | — | — |
| `ConcurrentConsumption` | Two consumptions of one value at the same time give one commit and one conflict | — | `OneUse`, `PendExact` |
| `ProviderLink` | Two accounts link one provider identity at the same time ([Link provider identities to accounts](account-linking.md)). Each link consumes its own login transaction, reads the absence of the pair record and of its account link, and writes both. One commits and the other conflicts, so the identity names one account | — | — |
| `BudgetCharge` | The charge of a [budget](grants.md#set-a-budget) commits in one step: it reads the replay floor at its version and the window record at its version or absence, writes the new sum, and ends at the end of the window. Two charges of one window at the same time give one commit and one conflict. Two charges of two windows, which read the same floor, both commit. A charge after the end of its window by the clock of the binding refuses and writes nothing | — | `BudgetHolds` of the `grant-approval` model |
| `Holds` | The hold of a [budget](grants.md#hold-a-budget-for-an-effect-in-your-store) and its index entry, in the shapes that the core writes. Two holds of the last units of one window at the same time give one commit and one conflict, so an open hold counts. A range read of the entries of one grant, of one owner, and of the site gives only the open holds there, as an [acknowledgement](grants.md#a-revocation-waits-for-each-open-hold) reads them. A settlement ends the entry of its hold and gives its record an end, and expiry then removes that record and no open hold | — | `BudgetHolds` and `AckHolds` of the `grant-approval` model |
| `AbsenceRace` | A grant change and a revocation race. The revocation writes its record, and the change reads its absence. Only one commits | — | — |
| `Expiry` | A stale expiry pass stops. A read of candidates gives at most its limit of ended records of its kind. A removal keeps a candidate that a commit extended after its selection, as a lagging index gives it | — | `NoLiveRemoved` |
| `Range` | A range read gives the records of its prefix after its key, in key order, up to its limit. It gives no record of another prefix, such as the administrator binding of another authority. A range read of each prefix that the core reads (`Kind::prefix_bytes`) gives the records of that prefix alone | — | — |
| `CommitSize` | The largest commit that the limits of the suite admit lands in one atomic step: one dependency and end for each dependency, and with a journal its dead-version record, one owner turn for each dependency less one, each intent, the audit record, and the outcome record (`driver::commit_items_min`) | — | — |
| `Fencing` | An earlier instance cannot commit across a start, restart, or restore. A join (`Store::instance`) installs no instance, so a driver of the open instance keeps committing when a peer joins. An activation fences the commits and the journal appends of each driver of the earlier instance, and a fenced driver preserves the original identities of in-flight and queued requests | — | `NoStaleCommit`, `PrimaryFence` |
| `Servers` | Two drivers on two clones of the binding: the second one joins with no fence, and a restart of either one leaves the other committing. Two removals of the two sign-in methods of one account race: the removal that holds the owner turn commits, the other one conflicts, and its retry refuses at the last sign-in method | — | `KeepsSignIn`, `Responsive` |
| `JournalFence` | Two requests for one head produce one successor. A different link at the same sequence refuses. An earlier instance cannot append or confirm durability | Journal | — |
| `AuditLog` | The audit log has the order of the commits. The audit record of a commit comes after each one that landed before, also after a start, and a start gives an instance number above the one of its source. Two concurrent commits with no common record both land. A read after a cursor gives each later record. Expiry removes the log from its start, and keeps the last ended record until the next one ends. A cursor whose record it removed gets a gap | — | `NoSkip` and `Ordered` of the [audit order model](../../models/audit-order/README.md) |
| `Retention` | A status read leaves the original request open. Audit and outcome records last through their declared end, rounded up by at most one second. After expiry removes the receipt, the issued credential still exists and lookup reports `Unknown` | — | `PassiveStatus` |
| `LostResponse` | A commit whose response is lost landed: after the next start, its outcome record and its audit are readable. A commit that crashed before it landed wrote nothing | Crash | `MissingOutcomeUnknown` |
| `FailedSync` | A failed sync gives its failure and stops the binding. No retried sync serves before a start, and no append since the last sync is durable | Crash, journal | — |
| `Restart` | After the loss of the process, the store keeps what its declaration states, and the driver serves again. A store that loses everything gets its anchors back from the journal | — | `Recovers` |
| `CrashPoints` | A crash at each commit point gives the outcome of the model after the next start: no entry, a void, or the creation entry. A lookup or an anchor change of the owner gets its answer only after the creation entry is durable | Crash, journal | `Recovers`, `AnchorKept` |
| `RefusalVoid` | A commit that gave its refusal leaves no entry that applies at a restore. After a crash between the refusal and its void, the outcome is unknown | Journal | `AnchorKept`, `RefusalHolds` |
| `RestoreJournal` | A restore from an old snapshot applies the journal: no unlinked passkey, revoked session, replaced grant revision, or revoked invitation is valid again. A signed request waits through the final journal sync. A replacement opens admission, and a missing outcome remains unknown | Journal | `NothingEndedValid`, `MissingOutcomeUnknown` |
| `RestoreFloors` | A start after a restore takes a new identity, so it releases no stamp twice, also from a snapshot of an abandoned history | Journal | `NoCounterReuse` |
| `RestoreRefusal` | A restore refuses a journal that has a gap, or that does not reach back to the mark of the snapshot | Journal | — |
| `RestoreAnchors` | A restore keeps each anchor that an acknowledged commit saw, so an account keeps a sign-in method. It adds no anchor whose commit did not land | Journal | `AnchorKept`, `AccountKeepsAnchorP`, `NoUncommittedAnchor` |
| `RestoreCompletions` | A restore completes an in-doubt bootstrap, recovery, invitation activation, and enrollment once, before it serves, also after a crash during the completions | Crash, journal | `AccountKeepsAnchorP`, `AdminKeptP`, `NoDoubtServing`, `OneUse` |
| `RestoreEnds` | An ordinary start finishes interrupted cleanup with zero consumptions to complete. Old challenges and approvals refuse. A fresh challenge survives delayed cleanup and the next start | Journal | `PrimaryFence` |
| `AlphaUpgrade` | An alpha store finishes cleanup when authority agrees. A disputed credential removal keeps admission closed until the operator confirms the source in the original instance | Journal | — |
| `StartAfterRestore` | A normal start after a restore voids no entry that the restore applied | Journal | `NothingEndedValid` |
| `Bootstrap` | The [local authority](local-authority.md) on the binding: a bootstrap value of one authority refuses at another, and after its end. Two concurrent uses of one value give one commit and one conflict or refusal, and a used value refuses. A remote call is admitted only for a live administrator binding, with a proof over the pending challenge of the binding. An owner re-bootstrap gives a new administrator, which ends the earlier binding with an unlink. Two concurrent unlinks of the last two administrators give one commit, also when the mark of the journal passes the first one, and the last binding stays. The report gives each issue and each consumption | — | `OneUse`, `OneBootValid`, `AdminKeptP` |
| `Rebootstrap` | An owner re-bootstrap of the local authority ends the earlier value. A restore from a snapshot before it does not make the ended value valid again, and loses the new value. After a restore, the report gives the live binding of an issue after the snapshot, and that administrator unlinks an earlier one. The unlink of the last administrator still refuses. A lookup of a lost re-bootstrap shows its commit and no value, and the next issue ends that value. A restore completes an in-doubt bootstrap only when the snapshot holds its value and no re-bootstrap ended it, and its client then proves the possession of its key | Journal; the lost responses and the in-doubt bootstraps need crash | `OneBootValid`, `NothingEndedValid`, `AdminKeptP` |

## Move cases

`suite::moves(make_source, make_destination)` runs the cases of an [authority export](export.md) (`suite::Move`). Each
case closes a source with the records of the seed of the suite, exports it, and imports the stream into a new
destination, which implements `rsauthnz::store::Import`. Both bindings need a journal, else each case is skipped. Run
it from a binding to itself, and between the binding and another one in each direction. It gives a
`Report<Move>`. This example is the rustdoc example of `rsauthnz_conformance::suite::moves`, and `cargo xtask test`
runs it:

```rust
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_conformance::suite;

let new = || Memory::new(Schedule::None);
let mut moves = pin!(suite::moves(new, new));
let Poll::Ready(report) = moves.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
    unreachable!("the memory binding does no I/O");
};
assert!(report.failures.is_empty(), "{report}");
assert!(report.skipped.is_empty(), "{report}");
```

| `Move` | Contract |
| --- | --- |
| `RoundTrip` | The import of a whole stream and its activation give the destination each record of each kind of `Form::Record` with its version, end, and form, and no record of a kind of `Form::Ended`. Each counter continues above each value of the source, a lookup finds a commit of the source, and the report of the import is the report of the export. Property: `NoCounterReuse` |
| `Closed` | After the cut-over, the source refuses a request and the start of a peer with `Error::Closed`. A reopen serves it again, and the peer then joins |
| `Site`, `Key` | A stream of another relying-party ID, or under a key without the fingerprint of the import, refuses with `Error::Site` or `Error::Key` and writes nothing: the whole stream imports after it |
| `Signature`, `Digest`, `Count` | A stream with a changed signature, a changed record, or one record less refuses with `Error::Signature`, `Error::Digest`, or `Error::Count`, and the destination refuses each start |
| `Journal`, `Gap` | A stream with no journal entry, or with a gap in its journal, refuses with `Error::Journal`, and the destination refuses each start |
| `Floor` | An import at a reading that is not after the export refuses with `Error::Floor`, and the destination refuses each start |
| `Partial` | A stream that ends before its manifest gives `Error::Incomplete`, and the destination refuses each start |
| `Occupied` | An import into a store that a start opened refuses with `Error::Started`, and into a store that holds an import with `Error::Occupied` |

## Limits

- `ConcurrentConsumption`, `ProviderLink`, `BudgetCharge`, `Holds`, and `AbsenceRace` decide two commits from one state, then run them at the same time. A
  binding that does not check the dependencies in its commit fails each run. A check that is not atomic with its
  write fails only when the two commits overlap in the store. Thus a pass does not prove the isolation of the store:
  the store owns that evidence, and the declaration states it.
- A binding without crash injection runs no crash case. It carries its own durability evidence.
- The journal cannot detect the loss of its own newest entries. `RestoreRefusal` removes entries that a later entry
  follows.
- The suite has no case of entries that commit out of their sequence order. The driver runs one operation at a time,
  so each commit follows the order of its journal entries. The replay of the entries gives one state in each order,
  and the permutation test of the journal rules checks it.
- `ReplayCapacity` and `ReplayReclaim` fill one shard at a time. With a one-record shard, `ReplayReclaim` uses separate runs for the insert and the commit.
  Declare a small capacity for the suite, such as the 256 records of the file example binding.
- Each driver of the suite takes the default `Limits` with the most `dependencies` whose largest commit fits
  `commit_items_max` and `commit_bytes_max` of the declaration. Thus a binding with a journal whose commit holds 100
  records passes at 30 dependencies, and `CommitSize` gives it a commit of 99 records. Give the driver of the application limits that
  fit in the same way: `Driver::new` refuses larger ones.
- `Expiry` extends a candidate between `Store::candidates` and `Store::remove`, so it checks that the removal compares
  the current end. It does not make the index of a binding lag.

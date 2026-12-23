# Test with the memory binding

The memory binding is the reference of the [storage contract](storage.md) for tests and examples. It implements
`rsauthnz::store::Store` and `rsauthnz::store::Journal` in the memory of the process, and it injects faults at the
primitives. The same faults and the same calls give the same results at each run.

Use it only for tests and for conformance. Never use it as a production store:

- A loss of the process loses all its state.
- Its state grows with the commits and the appends of the caller. It has no limit of its own, other than the memory
  of the process. With `with_retention`, an expiry pass removes the audit and outcome records after their end.
- `Store::candidates` scans the records of one kind for ended records, because the binding keeps no index of ends. A
  production binding keeps such an index, and `Store::remove` checks each current end again.

The binding is `rsauthnz_conformance::memory::Memory`, in the workspace member `rsauthnz-conformance`. The crate is
not published yet.

## Run a test with a fault

This example is the rustdoc example of `rsauthnz_conformance::memory`, and `cargo xtask test` runs it. The first
commit loses its response. The commit lands, the binding gives an error and stops, and a lookup after the next start
shows the commit:

```rust
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;

use rsauthnz::cbor::Value;
use rsauthnz::id::{AuthorityVersion, Human, Id, Principal};
use rsauthnz::limits::Limits;
use rsauthnz::store::{Instance, Kind, Store};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Audit, Change, Dependency, OperationId, Proposal};
use rsauthnz_conformance::memory::{Error, Memory, Schedule};
use rsauthnz_conformance::suite::{Fault, Subject};

/// The output of a future of the memory binding.
fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => unreachable!("the memory binding does no I/O"),
    }
}

let mut memory = Memory::new(Schedule::None);
let instance = ready(memory.start(Instance(0)))?;

// The proposal creates a credential.
let audit = Audit {
    actor: Principal::Human(Id::<Human>::new("acme", "u-17")?),
    action: Id::new("acme.auth", "credential.enroll")?,
    time: Reading::new(Duration::from_secs(1_000), Some(Duration::from_secs(1)), ReadingSource::Caller),
};
let credential = Kind::Credential.key(b"c-4")?;
let mut proposal = Proposal::new(OperationId::new(b"op-1")?, audit, &Value::Null, Limits::default())?;
proposal.read(Dependency::Absent(credential.clone()))?;
proposal.change(Change::Write {
    key: credential,
    version: AuthorityVersion::new(Id::new("acme", "auth")?, &[1])?,
    end: None,
    data: Box::new(*b"the credential record"),
})?;

// The commit lands, and its response is lost. The binding stops until the next start.
memory.inject(Fault::LostResponse);
assert_eq!(ready(memory.commit(&proposal, instance)), Err(Error::Crash(Fault::LostResponse)));
ready(memory.start(Instance(0)))?;
let outcome = ready(memory.outcome(&proposal.operation().id))?;
assert_eq!(outcome.as_ref(), Some(proposal.operation()));
```

Each future of the binding is ready at its first poll, so a test needs no executor. A test that waits for the
futures in an executor gets the same results.

1. Make the binding with `Memory::new(schedule)`. A new binding is stopped. To give each audit and outcome record an
   end, add `.with_retention(retention)` before the first commit.
2. For direct primitive calls, take the instance from `Store::start`. Give it to each commit and expiry call.
3. Call the primitives. After an error, call `Store::start` again, then check the state.

## Inject faults

`memory.inject(fault)` gives `fault`, a `rsauthnz_conformance::suite::Fault`, to the next call of its primitive. It
is a method of `rsauthnz_conformance::suite::Subject`, so import the trait. `memory.inject_application(fault)` gives a
fault of a commit to the next commit of a proposal of the application, and not to a commit of the driver itself, such
as the reservation of an owner turn before an anchor change. Use it to lose the reply of the commit of an operation.
`Schedule` selects the crashes of the other calls:

| `Schedule` | Faults |
| --- | --- |
| `Schedule::None` | No fault |
| `Schedule::Seeded(seed)` | Each commit, append, and sync takes a crash with a chance of one in 8. Each crash of the primitive in the table below has the same chance. The draw of each call is the RapidHash of the call with the seed, so a seed gives the same crashes at each run |

Each crash stops the clone that made the call. A failed sync stops each clone:

| Crash | Injected by | Primitive | Result | Durable state after the crash |
| --- | --- | --- | --- | --- |
| `Fault::CrashBeforeCommit` | `inject`, `inject_application`, or a seed | `Store::commit` | `Err(Error::Crash(fault))` | The commit wrote nothing |
| `Fault::LostResponse` | `inject`, `inject_application`, or a seed | `Store::commit` | `Err(Error::Crash(fault))` | The commit landed |
| `Error::CrashAfterCommit` | A seed only | `Store::commit` | The result of the commit. The next primitive gives the error | The commit landed when its result is `Accepted` |
| `Error::DelayedCommit` | A seed only | `Store::commit` | `Err(Error::DelayedCommit)` | The commit arrives at the next start or join, with its instance number. After a start it refuses and writes nothing. After a join of the same instance it can land |
| `Fault::CrashAfterAppend` | `inject` or a seed | `Journal::append` | `JournalWrite::Accepted`. The next primitive of the clone gives the error | The journal keeps the append until the next sync, which makes it durable. A start or a failed sync loses it |
| `Fault::FailedSync` | `inject` or a seed | `Journal::sync` | `Err(Error::Crash(fault))` | No append since the last sync is durable |

After a crash, the store keeps each commit that landed, and the journal keeps each entry whose sync returned. A failed
sync, a restart, and a start lose each append after the last sync, and the next append gets the first sequence of
the lost appends. Each primitive of the stopped clone except `Store::start` and `Store::instance` gives the error of
the crash until one of them.

## Restart, restore, and the journal

The journal is in a simulated failure domain apart from the store and its snapshots. Thus a restart and a restore
do not change the durable entries of the journal.

These operations are the methods of `rsauthnz_conformance::suite::Subject`, the test controls of the
[conformance suite](conformance.md). Import the trait to call them. The memory binding passes each case of the suite.

| Operation | Effect |
| --- | --- |
| `memory.restart()` | The loss of the process. The store loses all its records: the policy, audit, outcome, and intent records too. The binding stops |
| `memory.snapshot()` | Gives a `Snapshot` of the state of the store. The mark record of the store (`Kind::Mark`) holds its low-water mark, so the snapshot holds it too ([Restore journal](restore.md)) |
| `memory.restore(&snapshot)` | Installs the snapshot and the new instance under the same lock. The store takes commits at once, and refuses each commit of an earlier start. The appends after the last sync are lost. Then call `driver.restore(now)`, which applies the journal after the mark of the snapshot |
| `memory.lose(sequences)` | Removes the durable journal entries in the range `sequences`. `lose(..)` is the loss of the journal, and a smaller range is a gap. No later append gets the sequence of a removed entry |
| `memory.set_clock(reading)` | Each commit with a deadline reads `reading` in its step, until the next call. The first reading is the start of the Unix epoch, before each deadline of a test at a fixed time. Set a later reading to test a commit after its deadline. A binding with a clock record sets the record to the latest time of `reading`, or past each deadline for a reading with no bound, also when that lowers it |
| `memory.with_capacity(capacity)` | Sets the replay limits and rebuilds the index for existing records. A restore also uses the current limits |
| `memory.with_clock_record()` | The binding with a clock record (`Clock::Record`), as a store that reads no clock in a conditional write keeps one. Each commit and replay insert with a deadline compares the record, which only `Store::raise_clock` and `set_clock` change. The record starts at the Unix epoch, and a start, a restart, and a restore keep it |
| `memory.with_commit(size)` | The binding whose atomic commit holds at most `size`, a `store::Size` of records and bytes, as a store with a finite transaction does. A larger commit gives `Error::CommitSize` and writes nothing. The declaration states the bound, so `Driver::new` refuses limits whose largest commit does not fit it |
| `memory.with_clock(clock)` | The binding whose commits read `clock`, an `Arc<dyn Fn() -> Reading + Send + Sync>`: the clock of the host, such as the system clock with its bound. The web example and the native CLI example give it |

The memory binding also implements `rsauthnz::store::Import`, so it can take an [authority export](export.md). Its
writes land under the one lock while no start opened the binding, and a start keeps them.

If a restored share or shard exceeds its limit, a new record in that group gets `Full`.
The binding keeps every record on refusal. An expiry pass can remove ended records and make room.

A stopped handle gives the error of its crash, or `Error::Stopped`, until its next `Store::start` or
`Store::instance`. A crash at a commit or an append stops only the clone that made the call: the journal keeps an
accepted append, and the next sync covers it. A failed sync and a restart stop each clone. Each start and each
restore writes a larger instance number for the life of the binding. Thus a commit from each earlier start refuses,
also between a restore and the next start.

## Share the binding between callers

`Memory` is a handle. Its clones share one binding, so give each concurrent caller its own clone, such as the driver
of each server ([Run several servers on one store](servers.md)). One mutex holds all the state, so each primitive is
one atomic step, and each commit is serializable. Two commits that read the absence of one key give one commit and
one conflict.

## Declaration

`Store::declaration` gives:

| Field | Value |
| --- | --- |
| `isolation` | `Isolation::Serializable` |
| `crash_loss` | `CrashLoss::Everything`: the store is in the memory of the process |
| `retention` | `Duration::MAX` for both records, or the value of `with_retention`. Each audit and outcome record ends at the estimate of its audit time plus its retention. The sum saturates at `Duration::MAX`, so with the default no expiry removes a record. With a finite retention, an expiry pass after the end removes it |
| `crash_injection` | `CrashInjection::Supported` |
| `restore` | `Restore::Journal`, in the memory of the process, in a simulated domain apart from the store and its snapshots |
| `clock` | `Clock::Step`, or `Clock::Record` after `with_clock_record` |
| `key_bytes_max` | 2048 (`transition::Key::BYTES_MAX`) |
| `signatures` | 4,096 records in one shard, with 256 per agent key, or the limits from `with_capacity`. Only occupied groups have an end index. A count takes O(1) on average. Removing the earliest ended record in a group of n records takes O(log n) |
| `record_bytes_max` | `usize::MAX`: the binding keeps a record of each length in the memory of the process |
| `commit_items_max`, `commit_bytes_max` | `usize::MAX`, or the values of `with_commit` |

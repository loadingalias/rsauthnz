# Write a storage binding

This guide takes a backend author from an empty store to a binding that passes the [conformance suite]. A binding
connects rsauthnz to the store that the application chooses, for example a transactional database or a store with a
single writer. rsauthnz ships no storage backend, so a binding that passes the suite is the supported way to keep its
state.

You implement only primitives: one bounded effect for each call. The commit driver of the core ([`Driver`]) orders
every write: the journal entries, the commits, the owner turns, the voids, the creation entries, and the
acknowledgements. Several application servers can each run a driver on one binding. No step of this guide asks you
to order two writes, or to coordinate two servers. Each step names the public items that it implements. The
[memory binding] is the reference implementation of each primitive.

[conformance suite]: crate::suite
[memory binding]: crate::memory
[`Driver`]: rsauthnz::store::driver::Driver

## Prerequisites

- A store with one atomic conditional commit over a set of keys: a serializable transaction, or one atomic write
  that checks each condition first. A store with snapshot isolation or weaker cannot keep the contract.
- For restore support, a place for the restore journal outside the failure domain of the snapshots of the store.
  For example, use another host, disk, or bucket.
- An executor for the futures of the binding. The core runs no executor.

## Steps

1. [Declare the guarantees](#1-declare-the-guarantees).
2. [Keep the store instance number](#2-keep-the-store-instance-number).
3. [Read one record](#3-read-one-record).
4. [Commit a proposal](#4-commit-a-proposal).
5. [Keep audit and outcome records for their retention](#5-keep-audit-and-outcome-records-for-their-retention).
6. [Expire ended records](#6-expire-ended-records).
7. [Read one key prefix](#7-read-one-key-prefix).
8. [Keep the restore journal](#8-keep-the-restore-journal).
9. [Stop at each error](#9-stop-at-each-error).
10. [Run the commit driver](#10-run-the-commit-driver).
11. [Implement the test controls](#11-implement-the-test-controls).
12. [Run the suite](#12-run-the-suite).
13. [Take an authority export](#13-take-an-authority-export), optional.

## 1. Declare the guarantees

Give the guarantees of the binding in [`Store::declaration`], as a [`Declaration`]. [`Profile::new`] refuses a
declaration that cannot keep the contract, and the driver takes only a [`Profile`] that it accepted
([step 10](#10-run-the-commit-driver)). The suite calls it before the cases.

| Field | Set it to |
| --- | --- |
| `isolation` | [`Isolation::Serializable`] for a serializable transaction. [`Isolation::AtomicConditional`] for one atomic write that checks each dependency, absences included. Never claim either one for snapshot isolation |
| `crash_loss` | [`CrashLoss::Unsynced`] when a crash loses only the writes whose commit or sync did not return. [`CrashLoss::Everything`] when the store is in the memory of the process |
| `retention` | The least time after the audit time of its proposal for which the binding keeps an audit record and an outcome record ([step 5](#5-keep-audit-and-outcome-records-for-their-retention)) |
| `crash_injection` | [`CrashInjection::Supported`] when the binding implements [`Subject::inject`] ([step 11](#11-implement-the-test-controls)) |
| `restore` | [`Restore::Journal`] with the location and the failure domain of the journal, or [`Restore::Unsupported`] |
| `clock` | [`Clock::Step`] when the commit and the replay insert read a clock with its bound in their atomic step. [`Clock::Record`] for a store that reads no clock in a conditional write, such as DynamoDB or etcd: the binding keeps a clock record ([step 4](#4-commit-a-proposal)) |
| `key_bytes_max` | At least [`Key::BYTES_MAX`] |
| `signatures` | The [`Capacity`] of the replay records of HTTP signatures: the most records, the most records of one share, and the shards of the count ([step 4](#the-replay-insert)). Declare one shard when the writes of the store run one at a time, and more when concurrent writes of one counter conflict or wait. Declare a small capacity for the suite, which fills it |
| `record_bytes_max` | The most bytes in one record that the store keeps: the record form of a write, an intent record, an audit record, or an outcome record. Give at least [`record_bytes_min`] of the [`Limits`] of the driver, which grows with the changes of one proposal. [`Driver::new`] refuses a smaller bound with [`driver::Error::RecordBound`]. [`Driver::submit`] refuses a proposal with a larger record, so the binding never gets it |
| `commit_items_max` | The most records that one atomic commit of the store checks or writes, as [`commit_size`] counts them, less the records of the binding itself, such as its instance number. [`Driver::new`] refuses a bound below [`commit_items_min`] of its limits with [`driver::Error::CommitItems`]. A store with a finite transaction declares its limit, and the application gives the driver smaller [`Limits`] that fit it |
| `commit_bytes_max` | The most bytes of one atomic commit, as [`commit_size`] counts them, less the bytes of the binding itself. [`Driver::new`] refuses a bound below [`commit_bytes_min`] with [`driver::Error::CommitBytes`] |

The declaration selects the suite cases. A binding without crash injection skips the crash cases, and a binding
without a journal skips the restore cases. [`Report::skipped`] names each case that the binding skips.

[`Store::declaration`]: rsauthnz::store::Store::declaration
[`Declaration`]: rsauthnz::store::Declaration
[`Profile::new`]: rsauthnz::store::Profile::new
[`Profile`]: rsauthnz::store::Profile
[`record_bytes_min`]: rsauthnz::store::driver::record_bytes_min
[`Limits`]: rsauthnz::limits::Limits
[`driver::Error::RecordBound`]: rsauthnz::store::driver::Error::RecordBound
[`commit_size`]: rsauthnz::store::commit_size
[`commit_items_min`]: rsauthnz::store::driver::commit_items_min
[`commit_bytes_min`]: rsauthnz::store::driver::commit_bytes_min
[`driver::Error::CommitItems`]: rsauthnz::store::driver::Error::CommitItems
[`driver::Error::CommitBytes`]: rsauthnz::store::driver::Error::CommitBytes
[`Isolation::Serializable`]: rsauthnz::store::Isolation::Serializable
[`Isolation::AtomicConditional`]: rsauthnz::store::Isolation::AtomicConditional
[`CrashLoss::Unsynced`]: rsauthnz::store::CrashLoss::Unsynced
[`CrashLoss::Everything`]: rsauthnz::store::CrashLoss::Everything
[`CrashInjection::Supported`]: rsauthnz::store::CrashInjection::Supported
[`Restore::Journal`]: rsauthnz::store::Restore::Journal
[`Restore::Unsupported`]: rsauthnz::store::Restore::Unsupported
[`Key::BYTES_MAX`]: rsauthnz::transition::Key::BYTES_MAX
[`Report::skipped`]: crate::suite::Report::skipped
[`Subject::inject`]: crate::suite::Subject::inject

## 2. Keep the store instance number

Implement [`Store::start`]. It gives a new [`Instance`], and each commit compares its instance with the number of
the latest start ([step 4](#4-commit-a-proposal)). Thus a commit from an earlier start refuses, also when it arrives
late over the network. The driver calls it only to activate the store: at its first start, after the store lost its
state, and for work of the operator, such as a restore or an upgrade.

Implement [`Store::instance`]. It gives the number that the latest start installed, and it writes nothing. Give
`Instance(0)` when no start installed a number yet. A server that starts joins the store with this read, so the
servers that already serve keep their instance. A handle that stopped at an error
([step 9](#9-stop-at-each-error)) serves again after this call.

1. Give a number that is larger than each number that an earlier start gave, and larger than `after`. This applies
   also after a restart and after a restore. An import gives the number of its source in `after`.
2. Keep the counter of the numbers where a restore cannot lower it: in the failure domain of the journal. A
   restored lower number lets a delayed commit of the abandoned history land. A binding without a journal keeps the
   counter where a restart does not lower it.
3. Install the new number durably at the primary and the journal before `start` returns.
   Each destination checks its own number at the write.
4. Exclude earlier writers at both destinations before installing a snapshot.
   Keep the fresh number outside the snapshot. A single-writer binding can hold both directory locks through installation.

The number of the latest start before the restore is not enough, also when the restore keeps it. A delayed commit of
that start, for example from an old process that connects again, lands on the restored state. The design model
permits a restore only after a crash, and no commit of the run before the restore lands after it.

Never install a new number in [`Store::instance`]. A join that installs one fences each server of the open instance:
their commits refuse with [`Commit::Superseded`], and the suite case `Servers` fails.

### Spread the records that each request reads

Each commit compares the instance number. Each replay insert reads the replay floor, and at a binding with a clock
record ([`Clock::Record`]) each commit or insert with a deadline reads that record. In a store whose transactions
conflict on a shared item, as DynamoDB transactions do, one such item lets only one request at a time commit. Keep
the instance number, the clock record, and the replay floor in several copies, each copy in its own item:

1. Keep one copy for each shard of the count of signature records. Give a replay insert the copy of its shard
   ([`Capacity::shard`]), and a commit any copy, for example by its operation identity. The request compares the
   instance number, the clock record, the floor, and the number of [`Store::settle`] of that copy.
2. In [`Store::start`], take the next number from copy 1 in one atomic increment. Then raise each other copy to it,
   with a write that never lowers a copy. Return only when each copy holds the number. A start that crashes before
   that leaves some copies behind, and the next start raises them all.
3. In [`Store::instance`], read copy 1.
4. In [`Store::raise_clock`], raise the clock record of each copy. Give [`Raise::Done`] only when each copy is at or
   after the time, and [`Raise::Conflict`] when contention aborted a write.
5. When a commit writes the replay floor ([`floor_key`]), write the floor to each copy before the commit returns. An
   insert at a copy with an earlier floor refuses with [`Inserted::Floor`], which is safe.
6. In [`Store::settle`], read the last key of the audit log, and then raise the number of each copy.

The model `models/replica-commit/CopyFence.tla` checks rules 2 and 3: no commit of an earlier instance lands after a
start returned. Keep the count of each shard in its copy, so that an insert writes one shared item.

[`Raise::Done`]: rsauthnz::store::Raise::Done
[`Raise::Conflict`]: rsauthnz::store::Raise::Conflict

[`Store::start`]: rsauthnz::store::Store::start
[`Store::instance`]: rsauthnz::store::Store::instance
[`Instance`]: rsauthnz::store::Instance

## 3. Read one record

Implement [`Store::read`]. It gives the current [`Record`] of a [`Key`]: its version, its end, and its record form.
It gives `None` when no record has the key. It is a keyed read, and it never scans other records.

Implement [`Store::read_keys`]. It reads up to [`READ_KEYS_MAX`] keys in one store state: under one lock, or in one database snapshot.
One indexed query, such as `WHERE key IN (…)`, or one batch read returns the rows in one round trip. Map the rows back
to the requested positions. Return `None` at each missing position. If two keys match, return the same result at
both positions.

Store each key and each record form as opaque bytes. The first byte of a key names the [`Kind`] of its record, and
[`Kind::of`] gives it. The binding stores the records of every kind in the same way. These include the records that
the driver writes for itself: the mark record ([`Kind::Mark`]) and the replay floor ([`Kind::ReplayFloor`]).

During an upgrade, the servers of two releases use one store ([`Driver::upgrade`]). So a new version of your binding
can add a table, an index, or a column with a default. It never changes one that the version before it uses.

[`Store::read`]: rsauthnz::store::Store::read
[`Store::read_keys`]: rsauthnz::store::Store::read_keys
[`READ_KEYS_MAX`]: rsauthnz::store::READ_KEYS_MAX
[`Record`]: rsauthnz::store::Record
[`Key`]: rsauthnz::transition::Key
[`Kind`]: rsauthnz::store::Kind
[`Kind::of`]: rsauthnz::store::Kind::of
[`Kind::Mark`]: rsauthnz::store::Kind::Mark
[`Kind::ReplayFloor`]: rsauthnz::store::Kind::ReplayFloor

## 4. Commit a proposal

Implement [`Store::commit`]. It is the only primitive that writes audit or an outcome record. Do all of this in one
atomic step:

1. Compare the instance number of the call with the number of the latest start. When they differ, give
   [`Commit::Superseded`].
2. Read the outcome record of the operation identity: the key of [`outcome_record`]. When it exists, give
   [`Commit::Recorded`] with the operation of [`outcome_of`]. Give it also when a dependency no longer holds: a
   second submission of a commit never finds its own dependencies.
3. Check each [`Dependency`] of [`Proposal::dependencies`]. `Version(key, version)` holds when the record of `key`
   has that version. `Policy(version)` holds when the record of [`policy_key`] of its owner has that version.
   `Absent(key)` holds when no record has `key`. When one does not hold, give [`Commit::Conflict`].
4. When the proposal has a deadline ([`Proposal::deadline`]), read the clock of the binding, with the bound of its
   time source. When [`store::expired`] holds for the reading, give [`Commit::Expired`]. Read the clock in the step,
   after the checks of the dependencies. A reading before the step is not sufficient: the time from that reading to
   the write has no bound. A store that reads no clock in a conditional write declares [`Clock::Record`] and keeps
   one clock record beside its instance number, where a restore cannot lower it. [`Store::raise_clock`] sets it to the
   larger of the record and its argument in one conditional write. Give [`Commit::Expired`] when the record is at or
   after the deadline. Each driver raises the record, and the conformance case `Clock` checks it.
5. For each write of a new record of [`Kind::Signature`], count the records of the kind in its shard
   ([`Capacity::shard`]) and the records of its share ([`store::share`]). When [`Capacity::admits`] does not hold for
   the counts, choose the ended record with the earliest end where [`store::reclaim`] gives: in the share when the
   share is full, else in the shard. A record has ended when its end is before the clock of step 4: the earliest time
   of the reading, or the clock record. Never choose a record that the proposal changes. Check both counts after
   the proposed removal. Give [`Commit::Full`] if no eligible record exists or the new record still does not fit.
6. Remove each chosen record. Write each [`Change`] of [`Proposal::changes`], each record of [`intent_records`], and
   the audit and the outcome record of [`retained`]. `Change::End` removes its record. Write a change at the version that
   the record has too: an upgrade changes the form of a record and keeps its version. [`audit_key`] gives the key of
   the audit record from the last key of the audit log ([`Kind::Audit`]), the instance number, and the operation
   identity. Read that last key in the step, after the step takes its locks ([below](#the-settled-mark)).
7. Make the writes durable, then give [`Commit::Accepted`].

A conflict, an expiry, and a full capacity write nothing, and remove nothing. A step removes at most one ended
record for each new signature record. A store with a finite transaction size reserves room for each removal.
Index the records of the kind by
shard and end, and by share and end, so that the step finds the record with the earliest end in O(log n). Give an error only when the outcome is unknown, for example
after a lost connection or a timeout. An error is a crash ([step 9](#9-stop-at-each-error)).

Map the commit to the store:

- **Transactional database.** Run steps 1 to 7 in one transaction. Lock each key that it reads or writes, absent keys
  included, and then read. A serializable transaction needs no such lock, but its read of the last key of the audit log
  conflicts with each commit that runs at the same time. Read the clock in the transaction, after the reads of the
  dependencies: the clock of the database, or the clock of the binding while the transaction is open. A transaction
  that the database aborts wrote nothing: give [`Commit::Conflict`].
- **Store with a single writer.** Hold the writer for the checks, the reading of the clock, and the writes. Write all
  records in one batch, and make the batch durable before you give the result.
- **Atomic conditional write.** Put a condition for the instance number, for the absence of the outcome record, for
  each dependency, and for a deadline in the write. The condition of a deadline compares it with the time of the
  store server. When a condition fails, read the instance number and the outcome record. Give the result of the
  first check above that fails. A store whose conditions cannot read the time of the server cannot read a clock in the
  step, so it cannot commit a proposal with a deadline.

### The settled mark

Implement [`Store::settle`]. It gives the last key of the audit log, after no commit can land at or before that key any
more. [`settled`] reads the log to this mark, so a reader skips no commit that was in flight.

1. Read the last key of the log. When it is not after `after`, give it at once. A reader with nothing to read then
   costs one read and no lock.
2. Make each commit step in flight end. A step that begins later can go on:

   | The store | The commit step | The settled mark |
   | --- | --- | --- |
   | Transactional database | Takes a new lock of its own before its reads, and holds it until its writes are visible | Lists the locks after step 1, and waits for each one |
   | Single writer | Runs alone | Nothing: no step is in flight |
   | Atomic conditional write | Reads one number, then the last key of the log, and puts a condition for the number in its write. When only this condition fails, the write wrote nothing: read both again, and write again | Raises the number |

   A database that cannot list its locks can use one lock: each step takes it shared, and the settled mark takes it
   exclusive and releases it. But each new commit then waits behind the reader.

3. Give the key of step 1, not a later one. Give `None` for an empty log, and when the store confirms that contention
   stopped the call. The reader then asks again later.

The model `models/audit-order` checks both forms, and the suite case `AuditLog` checks a binding.

### The replay insert

Implement [`Store::insert_replay`]. It accepts the signature of one HTTP request once, with no audit record and no
outcome record. Do all of this in one atomic step, as for a commit:

1. Read the replay floor record ([`floor_key`]). When [`Insert::admits`] does not hold for it and the current
   instance number, give [`Inserted::Floor`].
2. When a record has [`Insert::key`], give [`Inserted::Present`].
3. Count the records of [`Kind::Signature`] in the shard of [`Insert::key`] ([`Capacity::shard`]) and the records of
   [`Insert::share`]. When [`Capacity::admits`] does not hold for the counts, choose the ended record with the
   earliest end where [`store::reclaim`] gives, as step 5 of the commit does, with the clock of step 4. Give
   [`Inserted::Full`] if no eligible record exists or its removal cannot make room.
   Keep a count of each shard and of each share. Change both in the same step.
   With one shard, a count of the kind in key order serves too.
4. Read the clock of the binding. When [`store::expired`] holds for [`Insert::deadline`] and the reading, give
   [`Inserted::Expired`]. A binding with [`Clock::Record`] gives it when its clock record is at or after
   [`Insert::deadline`].
5. Remove the record of step 3, if any. Write [`Insert::record`] at [`Insert::key`], make both durable together, and
   give [`Inserted::Accepted`]. An insert that gives another result removes nothing.

Return [`Inserted::Conflict`] when contention aborts the transaction and the store confirms that this attempt wrote nothing.
For example, PostgreSQL can report [a serialization failure] with SQLSTATE `40001`. The binding can serve the next request.
Return a primitive error after a lost reply. Stop the binding as required by [step 9](#9-stop-at-each-error).
The insert can already be durable. A later read of the key cannot identify which attempt wrote it.

[a serialization failure]: https://www.postgresql.org/docs/current/mvcc-serialization-failure-handling.html
[`Inserted::Conflict`]: rsauthnz::store::Inserted::Conflict

[`Store::commit`]: rsauthnz::store::Store::commit
[`Store::settle`]: rsauthnz::store::Store::settle
[`settled`]: rsauthnz::store::settled
[`Kind::Audit`]: rsauthnz::store::Kind::Audit
[`Store::insert_replay`]: rsauthnz::store::Store::insert_replay
[`floor_key`]: rsauthnz::store::floor_key
[`Insert::admits`]: rsauthnz::store::Insert::admits
[`Insert::key`]: rsauthnz::store::Insert::key
[`Insert::share`]: rsauthnz::store::Insert::share
[`Insert::deadline`]: rsauthnz::store::Insert::deadline
[`Insert::record`]: rsauthnz::store::Insert::record
[`Inserted::Floor`]: rsauthnz::store::Inserted::Floor
[`Inserted::Present`]: rsauthnz::store::Inserted::Present
[`Inserted::Full`]: rsauthnz::store::Inserted::Full
[`Inserted::Expired`]: rsauthnz::store::Inserted::Expired
[`Inserted::Accepted`]: rsauthnz::store::Inserted::Accepted
[`Kind::Signature`]: rsauthnz::store::Kind::Signature
[`Capacity`]: rsauthnz::store::Capacity
[`Capacity::admits`]: rsauthnz::store::Capacity::admits
[`Capacity::shard`]: rsauthnz::store::Capacity::shard
[`store::share`]: rsauthnz::store::share
[`store::reclaim`]: rsauthnz::store::reclaim
[`Commit::Full`]: rsauthnz::store::Commit::Full
[`Commit::Conflict`]: rsauthnz::store::Commit::Conflict
[`Commit::Superseded`]: rsauthnz::store::Commit::Superseded
[`Commit::Expired`]: rsauthnz::store::Commit::Expired
[`Proposal::deadline`]: rsauthnz::transition::Proposal::deadline
[`store::expired`]: rsauthnz::store::expired
[`Clock::Step`]: rsauthnz::store::Clock::Step
[`Clock::Record`]: rsauthnz::store::Clock::Record
[`Store::raise_clock`]: rsauthnz::store::Store::raise_clock
[`Commit::Recorded`]: rsauthnz::store::Commit::Recorded
[`Commit::Accepted`]: rsauthnz::store::Commit::Accepted
[`outcome_record`]: rsauthnz::store::outcome_record
[`outcome_of`]: rsauthnz::store::outcome_of
[`audit_key`]: rsauthnz::store::audit_key
[`intent_records`]: rsauthnz::store::intent_records
[`policy_key`]: rsauthnz::store::policy_key
[`Dependency`]: rsauthnz::transition::Dependency
[`Change`]: rsauthnz::transition::Change
[`Proposal::dependencies`]: rsauthnz::transition::Proposal::dependencies
[`Proposal::changes`]: rsauthnz::transition::Proposal::changes

## 5. Keep audit and outcome records for their retention

Write the audit and the outcome record of a commit with [`retained`]. It sets the end of each one to the estimate of
the audit time of the proposal ([`Audit::time`], [`Reading::estimate`]) plus its part of
[`Declaration::retention`], or to `Duration::MAX` past it. A store that keeps coarser times rounds the end up to its
precision, by at most one second. The audit time is a
[`Reading`] of the clock of the application, so [`store::expire`] compares like times, and the suite can check the
end.

The retention starts at the decision, not at the commit, so the binding keeps the records for the retention minus the
time from the decision to the commit. Declare a retention that includes this time.

[`Store::outcome`] is a provided method. It reads the outcome record with [`Store::read`], so you implement nothing
for it. A lookup after the retention gives an unknown outcome.

[`Declaration::retention`]: rsauthnz::store::Declaration::retention
[`retained`]: rsauthnz::store::retained
[`Audit::time`]: rsauthnz::transition::Audit::time
[`Reading`]: rsauthnz::time::Reading
[`Reading::estimate`]: rsauthnz::time::Reading::estimate
[`Store::outcome`]: rsauthnz::store::Store::outcome

## 6. Expire ended records

Expiry has two primitives, so an index of ends that lags the commits can find the candidates:

1. Implement [`Store::candidates`]. Give the keys of at most `limit` records of `kind` whose end is before `before`,
   for example from an index of end and key. An entry of the index can be stale. Give each such record that the store
   held at its latest start: a restore removes each record of some kinds, such as the sessions, with this read, until it
   gives none.
2. Implement [`Store::remove`]. Compare the supplied instance at the primary: a mismatch gives `Expiry::Superseded`.
   In the step that deletes each record, compare its current end with `before`, and keep a record that a commit
   extended. Return `Expiry::Removed(count)`. The deletions of one call need not be one atomic write.

The application captures `driver.instance()?` when it schedules cleanup. It passes that instance to [`store::expire`] for each bounded pass.
Each pass reads the candidates of each kind that [`Kind::ends`] names, and removes them. It reads the start of the audit
log with [`Store::range`] in place of candidates, because the log ends in its order. The `Expiry` case of the suite
extends a candidate between the two calls, and the record must stay.

[`Store::candidates`]: rsauthnz::store::Store::candidates
[`Store::remove`]: rsauthnz::store::Store::remove
[`store::expire`]: rsauthnz::store::expire
[`Kind::ends`]: rsauthnz::store::Kind::ends

## 7. Read one key prefix

Implement [`Store::range`]. It gives the first `limit` records whose key starts with `prefix` and comes after `after`,
in the byte order of the keys. With `None`, it starts at the prefix. It gives fewer records only when no more remain,
and never a record of another prefix. The keys of one prefix are one range of the key order, so an ordered index
reads them without a scan of other records.

[`Kind::prefix_bytes`] gives the bytes of the shortest prefix that the core reads of each kind, such as 33 for the
credentials and the activity of an account, 17 for the grants and sessions, and the kind byte alone for the intents,
owner turns, issuers, workloads, open holds, and the audit log. A store that partitions its keys can use
the first `prefix_bytes` bytes of each key as its partition key. Then each range of the core reads one partition. Only
rare operations of the operator, such as an authority export and an upgrade, read a kind whole. For them, read each
partition of the kind in turn and merge the records in key order. The `Range` case of the suite reads a prefix of each
length that `prefix_bytes` gives.

[`Store::range`]: rsauthnz::store::Store::range
[`Kind::prefix_bytes`]: rsauthnz::store::Kind::prefix_bytes

## 8. Keep the restore journal

A binding that supports restore implements [`Journal`], with the error type of its [`Store`](rsauthnz::store::Store). The driver
writes the record format, checks the hash chain, and applies the rules ([`journal`]). The binding stores bytes.

1. Keep the journal outside the failure domain of the snapshots, and declare it in [`Restore::Journal`].
2. Implement [`Journal::append`]. Compare the request instance and `append.after()` at the journal in the same atomic write.
   Compare both the sequence and the link. Include entries that await sync.
   Store `append.entry()` and install `append.head()` together.
3. Implement [`Journal::sync`]. Check the request instance at the journal before confirming durability.
   Return `JournalWrite::Accepted` on success. A failed comparison in either primitive gives `JournalWrite::Conflict` without a write.
   An I/O failure stops the binding. A later sync cannot establish that an earlier failed sync preserved the bytes.
4. Implement [`Journal::read`]. It gives at most `limit` durable entries ([`Entry`]) after the sequence `after`, in
   the order of their sequences. Give no append whose sync did not return. Do not fill or renumber a gap.
5. After a crash or a failed sync, drop each append after the last sync that returned. The next append gets the
   sequence after the last durable entry.
6. Frame each entry, for example with its length and a checksum. Then a start after a crash finds a torn last
   append, which no sync made durable, and drops it.

The head of a new journal is `Mark::EMPTY`. Preserve the head separately if retention can remove its entry.
Keep the instance and head at the journal destination. A conditional update or the journal writer's lock can protect both comparisons.
One conditional append checks both fields. One sync can cover several accepted entries.
Run the conformance suite with restore enabled and check the result of `JournalFence`.

A binding with no journal declares [`Restore::Unsupported`]. It implements [`Journal`] with methods that give an
error, because the driver and the suite never call them.

[`Journal`]: rsauthnz::store::Journal
[`journal`]: rsauthnz::store::journal
[`Journal::append`]: rsauthnz::store::Journal::append
[`Journal::sync`]: rsauthnz::store::Journal::sync
[`Journal::read`]: rsauthnz::store::Journal::read
[`Entry`]: rsauthnz::store::Entry

## 9. Stop at each error

An error of a primitive ([`Store::Error`] or [`Journal::Error`]) is a crash of the handle that called it:

1. After an error of a primitive, give an error from each primitive of that handle except [`Store::start`] and
   [`Store::instance`]. A handle that is one connection to a shared store stops alone. A binding whose handles share
   one writer, such as one process that writes local files, stops each handle.
2. A failed sync of the journal can lose the appends of each handle, so it stops each handle.
3. Serve again only after the next [`Store::start`] or [`Store::instance`] of the handle.
4. Do not retry a primitive inside the binding.

A failed sync stops commits too. A confirmed transaction conflict returns [`Commit::Conflict`] or [`Inserted::Conflict`], according to the primitive.

[`Store::Error`]: rsauthnz::store::Store::Error
[`Journal::Error`]: rsauthnz::store::Journal::Error

## 10. Run the commit driver

The application drives the binding with [`Driver`]. [`Driver::run`] gives each primitive call of the driver, an
[`Effect`], to the binding, and each [`Output`] back to [`Driver::give`], until the driver waits for a request. An error
of a primitive gives [`Output::Failed`], and nothing retries the primitive. `run` then gives you the first error, for your log.
[`Driver::commit`] submits a proposal, runs the driver, and recovers a lost reply. [`execute`] makes the call of one effect, for
a host that does work between two effects, such as a count of the journal appends. These functions are the same for each binding.

1. Make the driver with [`Driver::new`], from the [`Profile`] of the declaration of the binding and the [`Limits`].
   It refuses a record bound below [`record_bytes_min`] ([step 1](#1-declare-the-guarantees)).
2. Call [`Driver::start`] at first and after each crash, then settle. [`Driver::status`] gives
   [`Status::Serving`] when the store serves. Each server of the store makes its own driver on its own handle.
3. After a restore of a snapshot, call [`Driver::restore`], never [`Driver::start`].
4. Submit each proposal with [`Driver::submit`] and its [`Plan`], settle, and take the answer with
   [`Driver::take`].
5. Look up a lost outcome with [`Driver::lookup`], or recover it with [`Driver::recover`].

The documentation of the [`driver`] module gives each operation of the driver and its refusals.

[`driver`]: rsauthnz::store::driver
[`Driver::give`]: rsauthnz::store::driver::Driver::give
[`Driver::run`]: rsauthnz::store::driver::Driver::run
[`Driver::commit`]: rsauthnz::store::driver::Driver::commit
[`execute`]: rsauthnz::store::driver::execute
[`Driver::new`]: rsauthnz::store::driver::Driver::new
[`Driver::start`]: rsauthnz::store::driver::Driver::start
[`Driver::status`]: rsauthnz::store::driver::Driver::status
[`Driver::restore`]: rsauthnz::store::driver::Driver::restore
[`Driver::replace_journal`]: rsauthnz::store::driver::Driver::replace_journal
[`Driver::upgrade`]: rsauthnz::store::driver::Driver::upgrade
[`Driver::submit`]: rsauthnz::store::driver::Driver::submit
[`Driver::take`]: rsauthnz::store::driver::Driver::take
[`Driver::lookup`]: rsauthnz::store::driver::Driver::lookup
[`Driver::recover`]: rsauthnz::store::driver::Driver::recover
[`Status::Serving`]: rsauthnz::store::driver::Status::Serving
[`Plan`]: rsauthnz::store::driver::Plan
[`Effect`]: rsauthnz::store::driver::Effect
[`Output`]: rsauthnz::store::driver::Output
[`Output::Failed`]: rsauthnz::store::driver::Output::Failed

## 11. Implement the test controls

Implement [`Subject`] for the binding. It adds the controls of a test to the primitives. The clones of a subject are
handles of one binding, and each control acts on all of them. Two cases commit from two clones at the same time, and
the case `Servers` runs one driver on each of two clones.

| Control | Implement it so that |
| --- | --- |
| [`Subject::inject`] | The next call of the primitive of the [`Fault`] takes the fault ([below](#faults)) |
| [`Subject::restart`] | The process is lost. The store loses what `crash_loss` states. The journal keeps each entry whose sync returned, and loses each later append. The counter of instance numbers stays. The binding serves again after a start |
| [`Subject::snapshot`] | It gives a consistent copy of the complete state of the store, the mark record included. The copy holds no journal entry |
| [`Subject::restore`] | The state of the store is the copy again, with a fresh instance number ([step 2](#2-keep-the-store-instance-number)). The restore does not stop the binding: the store takes commits at once, as a restored database does, and refuses each commit of an earlier start. The journal keeps its durable entries, and loses each append after the last sync |
| [`Subject::lose`] | The durable entries with a sequence in the range are gone. The next append still gets the sequence after the last durable entry before the loss, so no entry gets a lost sequence again |
| [`Subject::set_clock`] | Each commit reads the reading in place of the clock of the binding ([step 4](#4-commit-a-proposal)), until the next call. A binding with a clock record sets the record to the latest time of the reading, or past each deadline for a reading with no bound. The suite sets the fixed time of each case |

### Faults

The suite gives these faults to [`Subject::inject`]. Each one is a crash of the binding: after it, the binding stops
as [step 9](#9-stop-at-each-error) states.

| [`Fault`] | The next call of | The binding writes | The call gives |
| --- | --- | --- | --- |
| [`Fault::CrashBeforeCommit`] | [`Store::commit`] | Nothing | An error |
| [`Fault::LostResponse`] | [`Store::commit`] | The commit, as a commit with no fault | An error |
| [`Fault::CrashAfterAppend`] | [`Journal::append`] | No durable entry: the crash loses the append | `JournalWrite::Accepted`. The next primitive gives an error |
| [`Fault::FailedSync`] | [`Journal::sync`] | No durable entry since the last sync | An error |

Most bindings can inject these faults in their own code, before or after the call to the store. A binding that
cannot inject them declares [`CrashInjection::Unsupported`], and carries its own evidence
([Crash evidence without crash injection](#crash-evidence-without-crash-injection)).

[`Subject`]: crate::suite::Subject
[`Subject::restart`]: crate::suite::Subject::restart
[`Subject::set_clock`]: crate::suite::Subject::set_clock
[`Subject::snapshot`]: crate::suite::Subject::snapshot
[`Subject::restore`]: crate::suite::Subject::restore
[`Subject::lose`]: crate::suite::Subject::lose
[`Fault`]: crate::suite::Fault
[`Fault::CrashBeforeCommit`]: crate::suite::Fault::CrashBeforeCommit
[`Fault::LostResponse`]: crate::suite::Fault::LostResponse
[`Fault::CrashAfterAppend`]: crate::suite::Fault::CrashAfterAppend
[`Fault::FailedSync`]: crate::suite::Fault::FailedSync
[`CrashInjection::Unsupported`]: rsauthnz::store::CrashInjection::Unsupported

## 12. Run the suite

Call [`suite::run`] in a test, in the executor of the binding. Give it a function that makes a new binding for each
case: an empty store and an empty journal that no other caller uses, for example in a new temporary directory or a
new database schema. The binding conforms when [`Report::failures`] is empty. Each [`Failure`] names its [`Case`]
and the check that failed. The documentation of the [conformance suite] gives a complete example.

[`suite::run`]: crate::suite::run
[`Report::failures`]: crate::suite::Report::failures
[`Failure`]: crate::suite::Failure
[`Case`]: crate::suite::Case

## 13. Take an authority export

A binding that takes an [authority export] implements [`Import`] beside [`Journal`]. Its two writes go into a store
that no start opened ([`Store::instance`] gives `Instance(0)`). The importer orders them, and only
[`Driver::import`] activates the store.

1. Implement [`Import::install`]. In one atomic step, write each record of the batch at its key, with its version,
   end, and data, and make the step durable. Give [`Installed::Open`] when a start opened the store, and
   [`Installed::Occupied`] when a record has a key of the batch. Then write nothing.
2. Implement [`Import::install_journal`]. Append the entries, at least one, after the mark `after`, and sync them. A
   journal with no entry takes `after` as its head first, so the first entry follows the low-water mark of the
   stream. Give [`Installed::Occupied`] when the journal has another head, and [`Installed::Open`] as `install` does.
3. Keep the writes through a start. The start of the activation then writes an instance number above the number of the
   source ([step 2](#2-keep-the-store-instance-number)).
4. Run [`suite::moves`] in a test, from the binding to itself, and between the binding and the memory binding in each
   direction. The binding takes an export when [`Report::failures`] is empty.

[authority export]: rsauthnz::export
[`Import`]: rsauthnz::store::Import
[`Driver::import`]: rsauthnz::store::driver::Driver::import
[`Import::install`]: rsauthnz::store::Import::install
[`Import::install_journal`]: rsauthnz::store::Import::install_journal
[`Installed::Open`]: rsauthnz::store::Installed::Open
[`Installed::Occupied`]: rsauthnz::store::Installed::Occupied
[`suite::moves`]: crate::suite::moves

## Read a failed case

The suite runs the driver on the primitives of the binding. A failed case shows a primitive that does not keep its
step. This table gives the step that each case checks first:

| [`Case`] | Step |
| --- | --- |
| `Commit` | [4](#4-commit-a-proposal), [3](#3-read-one-record) |
| `DependencyConflict` | [4](#4-commit-a-proposal) |
| `Deadline` | [4](#4-commit-a-proposal), [11](#11-implement-the-test-controls) |
| `Clock` | [4](#4-commit-a-proposal), [4](#the-replay-insert), [1](#1-declare-the-guarantees) |
| `ReplayInsert` | [4](#the-replay-insert), [6](#6-expire-ended-records), [11](#11-implement-the-test-controls) |
| `ReplayCapacity` | [4](#the-replay-insert), [1](#1-declare-the-guarantees) |
| `ConcurrentConsumption` | [4](#4-commit-a-proposal), [1](#1-declare-the-guarantees), [11](#11-implement-the-test-controls) |
| `ProviderLink` | [4](#4-commit-a-proposal), [1](#1-declare-the-guarantees), [11](#11-implement-the-test-controls) |
| `AbsenceRace` | [4](#4-commit-a-proposal), [1](#1-declare-the-guarantees), [11](#11-implement-the-test-controls) |
| `Expiry` | [6](#6-expire-ended-records) |
| `Range` | [7](#7-read-one-key-prefix) |
| `CommitSize` | [1](#1-declare-the-guarantees), [4](#4-commit-a-proposal) |
| `Fencing` | [2](#2-keep-the-store-instance-number), [4](#4-commit-a-proposal), [11](#11-implement-the-test-controls) |
| `Servers` | [2](#2-keep-the-store-instance-number), [9](#9-stop-at-each-error), [11](#11-implement-the-test-controls) |
| `AuditLog` | [4](#the-settled-mark), [2](#2-keep-the-store-instance-number), [6](#6-expire-ended-records) |
| `Retention` | [5](#5-keep-audit-and-outcome-records-for-their-retention), [6](#6-expire-ended-records) |
| `LostResponse` | [4](#4-commit-a-proposal), [5](#5-keep-audit-and-outcome-records-for-their-retention), [9](#9-stop-at-each-error), [11](#11-implement-the-test-controls) |
| `FailedSync` | [8](#8-keep-the-restore-journal), [9](#9-stop-at-each-error), [11](#11-implement-the-test-controls) |
| `Restart` | [1](#1-declare-the-guarantees), [11](#11-implement-the-test-controls) |
| `CrashPoints` | [8](#8-keep-the-restore-journal), [9](#9-stop-at-each-error), [7](#7-read-one-key-prefix), [11](#11-implement-the-test-controls) |
| `RefusalVoid` | [8](#8-keep-the-restore-journal), [11](#11-implement-the-test-controls) |
| `RestoreJournal` | [8](#8-keep-the-restore-journal), [3](#3-read-one-record), [11](#11-implement-the-test-controls) |
| `RestoreFloors` | [8](#8-keep-the-restore-journal), [11](#11-implement-the-test-controls) |
| `RestoreRefusal` | [8](#8-keep-the-restore-journal), [11](#11-implement-the-test-controls) |
| `RestoreAnchors` | [8](#8-keep-the-restore-journal), [11](#11-implement-the-test-controls) |
| `RestoreCompletions` | [4](#4-commit-a-proposal), [8](#8-keep-the-restore-journal), [11](#11-implement-the-test-controls) |
| `RestoreEnds` | [8](#8-keep-the-restore-journal), [11](#11-implement-the-test-controls) |
| `ReplaceJournal` | [8](#8-keep-the-restore-journal), [11](#11-implement-the-test-controls) |
| `StartAfterRestore` | [8](#8-keep-the-restore-journal), [11](#11-implement-the-test-controls) |
| `Bootstrap` | [4](#4-commit-a-proposal), [3](#3-read-one-record), [7](#7-read-one-key-prefix) |
| `Rebootstrap` | [4](#4-commit-a-proposal), [7](#7-read-one-key-prefix), [8](#8-keep-the-restore-journal), [11](#11-implement-the-test-controls) |

The failure messages of the cases name these effects of the driver on the primitives:

- **The floor before a value.** A commit can write a counter value, such as a grant revision, from
  [`Driver::allocate`]. Each driver gives values only from its own blocks, and it appends the floor entry
  ([`Floor`]) of each block and syncs before it gives a value of the block. Thus two servers never give one value,
  and a restore never gives a released value again.
- **The owner turn of an anchor change.** Before an anchor change, such as the removal of a passkey, the driver
  writes the turn record of each owner ([`Kind::Turn`]) in one commit. The commit of the change reads each turn and
  advances it, and a later commit ends it. A peer that finds a turn of a stopped server finishes or retires it.
- **The end entry before a commit.** Before a commit that removes authority, the driver appends an end entry and
  syncs. A restore applies it, so a snapshot cannot make an unlinked passkey or a revoked grant valid again.
- **The creation entry before the answer.** After an accepted commit that creates an anchor, such as a passkey, the
  driver appends its creation entry and syncs. Only then does it answer. A lookup reports the commit only after the
  entry is durable.
- **The void of a refusal.** After a conflict, or the outcome record of another request, the driver appends a void
  of the end entry and syncs. Only then does it give the refusal. A restore ignores a voided entry, so the refusal stays true.
- **A join at each start.** The driver reads [`Store::instance`] and the replay floor. When the floor names the
  instance, the driver reads the mark record and the journal after its mark, and serves with no write of an
  instance. It settles the work of its own operations that a crash cut.
- **Reconciliation at each activation.** After [`Store::start`], the driver reads the mark record and the journal
  after its mark. It writes the missing creation entry of each anchor commit that landed, and a void of each end
  entry whose commit did not land.
- **Restore.** [`Driver::restore`] applies each entry after the mark of the snapshot before the store serves. It
  ends each record that a fact ends, writes each anchor that a creation entry made, raises each floor, and ends each
  session, each pending sign-in challenge, and each approval ([`Kind::lapses`]). A replacement resumes recorded cleanup
  even when zero consumptions need completion.
  The driver publishes the replay floor after the final journal sync. Until then, the binding returns [`Inserted::Floor`].
- **Loss of the journal.** [`Driver::replace_journal`] reads the journal from the first entry before it installs an
  instance. It refuses a journal with changes. The new mark separates two counters above each earlier identity.
  The restore keeps the state of the store. A backup can lack later revocations.
- **The completion of in-doubt consumptions.** A consumption that pays for an anchor, such as an enrollment, is in
  doubt after a restore when the snapshot has no outcome record of it. The driver commits it again under its
  operation identity before the store serves.

The documentation of the [`journal`] module gives the entries and the rules.

[`Driver::allocate`]: rsauthnz::store::driver::Driver::allocate
[`Floor`]: rsauthnz::store::journal::Floor
[`Kind::lapses`]: rsauthnz::store::Kind::lapses
[`Kind::Turn`]: rsauthnz::store::Kind::Turn

## Crash evidence without crash injection

The suite skips each crash case of a binding that declares [`CrashInjection::Unsupported`]: `LostResponse`,
`FailedSync`, `CrashPoints`, and `RestoreCompletions`. It also skips the crash parts of `RefusalVoid`,
`RestoreAnchors`, and `Rebootstrap`. The author of such a binding gives evidence of the same outcomes:

1. A commit whose response is lost landed. After the next start, a lookup finds its outcome record and its audit.
2. A commit that crashed before it landed wrote nothing.
3. A failed sync stops the binding. After the next start, the journal holds only the entries whose sync returned.
4. After a crash at each effect of the driver, the next start gives the outcome of the case `CrashPoints`.

One method is to run the driver in a child process, and stop the process at random effects. Then start again, and
check each outcome.

## Disk durability

The suite runs in one process, so it cannot show that a durable commit or a sync survives the loss of power. That
evidence is about the backend, and its author owns it. Record the settings of the store that make a commit and a
sync durable when they return, and the evidence that the device keeps them.

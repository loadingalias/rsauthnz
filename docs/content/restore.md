# Restore journal

A snapshot of a store cannot show that it is current. A restore from an old snapshot can bring back a revoked
credential, or lose the last sign-in method of an account. A binding that supports restore therefore keeps a
restore journal outside the failure domain of its snapshots. The journal records each fact that removes authority,
the creation of each authority anchor, the voids of refused operations, and the allocation floors. Before the
restored store serves, it applies the journal entries after the snapshot.

The binding implements the primitives of `rsauthnz::store::Journal` ([Storage contract](storage.md)). The module
`rsauthnz::store::journal` gives the record format, the check of the hash chain, and the rules. The rules are pure
functions: they do no I/O and order no write. The commit driver of the core, `rsauthnz::store::driver`, calls the
rules and orders each effect ([The commit driver](#the-commit-driver)). A binding implements only primitives.

## What the binding keeps

1. Keep the journal in its own failure domain, and declare it in `Restore::Journal { location, failure_domain }`.
2. Snapshot the complete store state. The mark record of the store (`Kind::Mark`) holds its low-water mark, a
   `journal::Mark`: the sequence and the link of an entry. The state reflects each entry at or below that sequence,
   and the driver writes the record, so each snapshot holds its mark.
3. Keep each entry after the low-water mark of the oldest snapshot that a restore can still use. Delete the others: an
   entry holds the data of the anchors that its commit made, such as a name and a public key.
4. Treat a failed sync as a crash. Do not retry it.

The journal cannot detect the loss of its own newest entries, and its chain cannot detect a change of its newest
entry. Thus the protection holds only for the events that the declared failure domain survives.

## Entries

Each entry has its sequence, the identity of the operation that wrote it, and a body (`journal::Body`):

| Body | Written | What it records |
| --- | --- | --- |
| `End(End)` | Before the commit | Each fact that the commit makes true. A consumption that pays for an anchor also records its transition (`Consumption`): the request binding, the consumed value, the dependency keys, and the anchors that it creates |
| `Creation(anchors)` | After the commit, before the acknowledgement | Each anchor that the commit created: its key, its role and owner, and the record that the commit wrote |
| `Void(sequence)` | Before a refusal returns, or at reconciliation | The end or creation entry with that sequence did not commit. No rule reads it |
| `Floor(Floor)` | At each start of a driver, before its first stamp | The highest identity that a start of a driver reserved. Each start takes the next one, so no stamp repeats |

A fact (`journal::Fact`) states that each version of a record at or below a version is dead. An end of a record
gives a fact at the version that the proposal read. A write gives a fact only for a version that it replaces, such as
a session renewal or a grant change. A rotation, a recovery, and a revocation of a
[workload](workload.md#after-a-restore) are such writes too. A fact only removes authority, so a replay of the
entries in any order, or more than once, gives the same state.

For a [provider session](provider-sign-in.md#accept-a-signed-logout), renewal and revocation also end the old versions of its index entries.
A partial logout can resume from a snapshot that holds its progress record. Only the same signed token can continue before expiry.
The final page journals the end of that record. Restoring an older snapshot cannot reopen a completed logout.
Without progress, the new replay floor applies.

An anchor has a `journal::Role`: a sign-in method, a CLI credential, a recovery value, the account state, the last
revision after an [erasure](accounts.md#erase-an-account), or the account record of an account (`Id<Human>`), an
administrator binding of the authority (`Id<Authority>`), or the name record of a name of the directory, at the digest
of its key ([Manage accounts](accounts.md#the-model)). The owner of the role is the owner of its turn. The last-anchor
check guards only a sign-in method, a recovery value, and an administrator binding.

## Stored form and chain

The stored form of an entry is the canonical CBOR array
`["rsauthnz.journal.1", sequence, link, operation, body]`. The link is the SHA-256 digest of the stored form of the
entry before it. The first entry holds 32 zero bytes (`Mark::EMPTY`). `head.next(&operation, &body, limits)` gives
a prepared append. Its `entry()` holds the bytes and sequence. Its `head()` identifies the successor. It refuses an entry that a history
with the same limits cannot read back (`Error::Cbor`).

A `History` reads the journal after a low-water mark:

1. Start it with `History::new(mark)`.
2. Read pages with `Journal::read(history.head().sequence, limit)`, and add each one with
   `history.extend(&page, limits)`.
3. Stop at an empty page. `history.head()` gives the mark after which the next entry follows.

The first entry after the mark must hold the link of the mark. Thus a journal of another history refuses, also when
its sequences are the same.

| Refusal | Cause | Recovery |
| --- | --- | --- |
| `Error::Missing(sequence)` | The journal has no entry with this sequence: it does not reach back to the mark, or it has a gap | Refuse the activation. Restore from another snapshot, or repair the journal |
| `Error::Changed(sequence)` | The entry does not hold the link of the entry before it, or of the mark: the retained history changed, or the journal is of another history | Refuse the activation. Restore with the journal of the snapshot's history |
| `Error::Form(sequence)` | The entry has no valid form within the limits | Refuse the activation |

This example is also the example of the `rsauthnz::store::journal` module documentation, and `cargo xtask test`
runs it. The removal of a passkey gives one fact, and a restore from the empty mark reads it back:

```rust
use rsauthnz::cbor::Value;
use rsauthnz::id::{AuthorityVersion, Human, Id, Principal};
use rsauthnz::limits::Limits;
use rsauthnz::store::journal::{self, Body, History, Mark};
use rsauthnz::store::Kind;
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Audit, OperationId, Proposal};

let owner = Id::new("acme", "auth")?;
let audit = Audit {
    actor: Principal::Human(Id::<Human>::new("acme", "u-17")?),
    action: Id::new("acme.auth", "credential.remove")?,
    time: Reading::new(core::time::Duration::from_secs(1_000), None, ReadingSource::Caller),
};
let passkey = Kind::Credential.key(b"c-4")?;
let mut proposal = Proposal::new(OperationId::new(b"op-1")?, audit, &Value::Null, Limits::default())?;
proposal.end(passkey, AuthorityVersion::new(owner, &[3])?)?;

// The removal of the passkey is a fact: each version of the record at or below 3 is dead.
let entries = journal::entries(&proposal, &[], &[])?;
let end = entries.end.ok_or("an end entry")?;
let append = Mark::EMPTY.next(&proposal.operation().id, &Body::End(end), Limits::default())?;

// A restore from a snapshot with the empty mark reads the journal from its first entry.
let mut history = History::new(Mark::EMPTY);
history.extend(core::slice::from_ref(append.entry()), Limits::default())?;
assert_eq!(history.head(), append.head());
assert_eq!(journal::replay(history.entries())?.facts().count(), 1);
```

## Rules

A rule that reads the store takes a `journal::Reads`: the version of each record, or `None` for no record, and
whether each operation has an outcome record. Read each key of `history.keys()` and each operation of
`history.operations()`. A rule that needs a read that `Reads` does not have gives `Error::Unread`.

| Rule | Inputs | Result |
| --- | --- | --- |
| `journal::entries(&proposal, replaced, anchors)` | The proposal, the keys of the writes that replace a dead version, and the role of each anchor that it creates | `Entries`: the end entry, or `None`, and the anchors of the creation entry. `Error::Proposal` for a declaration that names no write, a new provider link, recovery value, or administrator binding with no role, or a commit that consumes two values that pay for an anchor |
| `Floor::reserve(kind, durable, value, block)` | The durable floor of a counter, the value that a commit allocates, and the block size | The floor entry that must be durable before the commit, or `None` when the floor covers the value. One floor entry covers each block |
| `journal::keeps_anchor(&change, held, &state)` | The entries of an anchor change, the anchors of its owners that the store holds, and the state of the journal | `true` when each account whose sign-in method or recovery value the change ends keeps a sign-in method, and the authority whose administrator binding it ends keeps another one. It counts the anchors that no fact of the journal ends, and the sign-in methods that the same consuming commit creates. A recovery value and a CLI credential do not count. The last revision of an erased account counts, because that account needs no way in |
| `journal::overtaken(&change, held, reads, &state)` | The entries of an anchor change, the anchors of its owners that the store holds, the dependencies of the proposal, and the state of the journal | `true` when an entry ended the consumed value, a held anchor, or the account revision that the change read. The driver then gives a conflict and appends no end entry, so no restore completes the change |
| `state.acknowledges(anchor_commits)` | Each commit of the owner that created an anchor | `true` when each one has its creation entry. Only then is an anchor change of the owner, or a lookup that reports it, acknowledged |
| `journal::reconcile(&history, &reads, candidates)` | The history after the mark of the current store, its reads, and each anchor commit that has no end entry | `Reconciliation`: the missing creation entries, and a void for each end entry whose fact does not hold. A missing outcome record gives no void |
| `journal::low_water(&history, &reads)` | The history after an earlier mark, and the reads of the captured state | The low-water mark of the snapshot, across all owners, with its link. The newest floor of each counter stays after the mark |
| `journal::restore(&history, &reads)` | The history after the mark of the snapshot, and the reads of the snapshot's state | `Activation`, below |
| `journal::replay(entries)` | Entries in any order | `State`: the highest dead version of each record, the anchors, the creation entries, and the highest floor of each counter |
| `history.state()` | A history, which can have new entries since the last call | The same `State` as `journal::replay(history.entries())`. It applies only the new entries, so its cost follows them. After a new void, it replays each entry again. The commit driver reads it before each commit |

## Restore decision

`journal::restore(&history, &reads)` gives an `Activation`. `reads` has the snapshot's state before the restore
applies an entry. The activation states what the restored store applies before it serves:

1. End each record whose version is at or below the version of its fact (`facts`).
2. Write each anchor that a creation entry made after the snapshot, and that no fact ends (`anchors`).
3. Raise the counter of each floor past its value (`floors`).
4. End each pending record of a kind whose consumption pays for no anchor: a sign-in challenge, the challenge of a
   CLI call, or an operation approval (`ends`).
5. Commit each in-doubt consumption again under its operation identity, in journal order (`completions`). Keep
   the list until each one commits, so that a crash before that does not end the restore. The driver keeps it in
   the mark record.
6. Finish reconciliation and sync the final mark to the journal. Publish the replay floor for the current instance.
   Signed requests can now pass the replay check.

A consumption entry is in doubt when the snapshot has no outcome record of its operation, and the history has no
creation entry of it. A known commit of the same value excludes it. A candidate completes when no earlier completion
spent its value, and each anchor that it creates is absent. A record that a fact ends is absent, so a rename, which
replaces the account record, completes too. A bootstrap value must also be in the snapshot, and no re-bootstrap entry
may end it. Otherwise the value stays consumed. A completion does not compare the versions or the policy that the
first attempt read. The known commits are the outcome records of the snapshot and the creation entries after the
mark. Thus the expiry of an outcome record is outside the checked rules: the design model does not check it. After a
restore, an outcome lookup that finds no record gives an unknown outcome.

The history holds each entry after the mark in memory, so the cost of a restore is linear in those entries.

## Settle the holds of an application

The journal has no entry of a [hold](grants.md#hold-a-budget-for-an-effect-in-your-store), because a hold removes no
authority. So a restore can lose the record of a hold, or bring back a settled hold as open. An application that takes
holds does these steps after a restore of this store, before it serves:

1. For each operation of its own store with no outcome, it commits a refusal under the key of the receipt. A
   transaction from before the restore can then commit no effect.
2. It captures the hold of each effect that committed, and it voids each operation that it refused. A capture of a lost
   hold refuses with `Error::NoHold`. Nothing is left to settle, because the replay floor refuses each charge of its
   window.

No reply names a lost hold. So without the first step, a revocation can give `Ack::Done` 300 seconds after the replay
floor while a transaction from before the restore can still commit.

## Upgrade an alpha store

Call `driver.start(now)` on the existing store. The driver reads the alpha mark and its journal.
An older mark can say that a restore started and still leave its completion unknown.
When the primary and journal agree on authority, the driver ends pending sign-in challenges, CLI call challenges, and operation approvals once.
It then opens replay admission. People can restart a pending sign-in or approval. Clients can sign again after the new replay floor.

If the store needs review, the driver returns `Status::Refused(Error::AlphaReview { instance, sequence })`.
Admission stays closed. The primary records and journal entries remain available for inspection.

1. Inspect the journal entry at `sequence` and the primary record it concerns.
2. Check the storage recovery history to establish which primary the binding opened.
3. Give the verified history to the same driver with `driver.resolve_alpha(instance, source, now)`.
4. Run its storage effects. Resume service only when `driver.status()` returns `Status::Serving`.

| Verified storage history | Value of `source` | Result |
| --- | --- | --- |
| The primary kept every committed write. Its last restore finished before the interruption. | `AlphaSource::Intact` | Ordinary reconciliation can cancel an uncommitted removal. Live challenges survive. A retained receipt or creation entry that proves the removal committed keeps the store closed. |
| The binding installed a snapshot. | `AlphaSource::Snapshot` | Restore applies the journal, finishes eligible consumptions, clears pending ceremonies, and sets the replay floor. |

Import `AlphaSource` from `rsauthnz::store::driver`. If the storage history is unknown, leave admission closed.
Conflicting record contents at the same credential version need a trustworthy store copy. Either selection keeps that conflict closed.
After `Error::Superseded`, obtain a current review before acting. A decision belongs to the storage instance that requested it.

## The commit driver

`rsauthnz::store::driver::Driver` is the one sequencer of the protocol. It gives the binding one effect at a time,
and the binding executes the primitive and gives its output back. This example is also the example of the
`rsauthnz::store::driver` module documentation, and `cargo xtask test` compiles it:

```rust
use rsauthnz::store::driver::{Driver, Effect, Output};

/// Executes each effect of `driver` until it has none. `execute` stands for the primitives of a binding.
fn run(driver: &mut Driver, mut execute: impl FnMut(Effect<'_>) -> Output) {
    while let Some(effect) = driver.effect() {
        let output = execute(effect);
        driver.give(output).expect("the output answers its effect");
    }
}
```

| `Effect` | Primitive | `Output` |
| --- | --- | --- |
| `Start` | `Store::start` | `Started(instance)` |
| `Instance` | `Store::instance` | `Instance(instance)` |
| `Read(key)` | `Store::read` | `Read(record)` |
| `Commit(proposal, instance)` | `Store::commit` | `Committed(commit)` |
| `Candidates(kind, before, limit)` | `Store::candidates` | `Candidates(keys)` |
| `Remove(keys, before, instance)` | `Store::remove` | `Removed(Expiry::Removed(count))` or `Removed(Expiry::Superseded)` |
| `Range(prefix, after, limit)` | `Store::range` | `Range(records)` |
| `RaiseClock(latest)` | `Store::raise_clock` | `Raised(raise)` |
| `Append(append, instance)` | `Journal::append` | `Appended(result)` |
| `Sync(instance)` | `Journal::sync` | `Synced(result)` |
| `ReadJournal(after, limit)` | `Journal::read` | `Journal(entries)` |

`Debug` of an effect and of an output shows the length of a journal entry (`Append`, `store::Entry`) and of record
data, and never their bytes, because they hold record forms such as the claims of a CLI credential. Thus an executor
can log each effect.

The core gives this loop for each binding that implements `Store` and `Journal`:

| Operation | Use |
| --- | --- |
| `driver.run(&mut binding).await` | Gives each effect to its primitive and each output back, until the driver waits |
| `driver.commit(&mut binding, proposal, plan, now).await` | Submits the proposal, runs the driver, and gives the `Outcome`. After a lost reply, it starts the driver again and recovers the operation ([Recover a lost reply](servers.md#recover-a-lost-reply)), so it never repeats one |
| `store::driver::execute(&mut binding, effect).await` | The output of one effect, for a host that does work between two effects, such as a count of journal appends |

The binding reads its own clock for the commit of a proposal with a deadline (`proposal.until`), in the atomic step
of the commit ([Commit](storage.md#commit)). The driver reads no clock for it. A test gives a controlled clock:
`memory.set_clock(reading)`, or `Subject::set_clock` of the conformance suite.

Give `Output::Failed` when a primitive fails. It is a crash: the driver stops (`Status::Down`), gives an unknown
outcome to the operation in progress, and serves again only after `driver.start(now)`. Do not retry the primitive.

A drop of the future of `driver.run` or `driver.commit` while the binding works on an effect loses the output of that
effect. This occurs, for example, when an HTTP server drops the request of a client that disconnects. The next
`driver.run` gives that output as `Output::Failed`, so the binding never gets the effect again. A dropped
`driver.commit` keeps no answer. A host that runs its own loop of `effect` and `give` gives `Output::Failed` itself
when it loses an output.

Several servers can each run a driver on one store. [Run several servers on one store](servers.md) gives the setup,
the recovery of a lost reply, and the cost of each shared operation.

1. Call `driver.start(now)` at first, and after each crash. When the replay floor names the installed instance, the
   start joins it: it reads the mark record and the journal after its mark, and writes no instance. Otherwise it
   activates a new store instance number, writes the missing creation entries and the voids of reconciliation, and
   publishes the replay floor. Then it settles the work that a crash of this driver cut, reserves two blocks of the
   counter, and serves.
2. Exclude earlier writers at both destinations before installing a snapshot. After installation, call `driver.restore(now)`.
   A binding without a journal returns `Error::Unsupported`.
   The driver records the restore instance before it applies the journal or deletes pending challenges and approvals.
   After that record is durable, an ordinary start resumes an interrupted restore, even when zero consumptions need completion.
   A matching replay floor confirms that recovery finished. A later start keeps challenges issued after recovery.
   Each receiver of security events gets [`events-lost-1`](events.md#events-lost-1) after a restore, and the log of the
   [receipts](receipts.md) gets another name.
3. Submit a commit with `driver.submit(proposal, plan)`. The `Plan` gives the anchors of the owners that the store
   holds, the writes that replace a dead version, and the role of each new anchor. Take the answer with
   `driver.take(ticket)`. A proposal with a record longer than `record_bytes_max` refuses with
   `Error::RecordBytes`, and the binding never gets it.
4. Look up a lost outcome with `driver.lookup(operation)`. A matching record gives `Lookup::Committed` after the
   creation entry of an anchor commit is durable. A request binding mismatch, or a closure, gives `Lookup::Refused`.
   A missing record gives `Lookup::Unknown`, including after expiry or restore. This read leaves the original
   request open.
5. Recover a lost outcome with `driver.recover(handle, now)`, with the handle of `driver.handle(&proposal)` before the
   submission. A missing record in the instance and the retention of the handle gives `Recovered::Fresh`: a closure
   fences the original. [Recover a lost reply](servers.md#recover-a-lost-reply).
6. Move the store to another binding with `driver.cut_over(now)`, the export and the import of `rsauthnz::export`, and
   `driver.import(&checked, now)` at the destination ([Move an authority to another store](export.md)). The cut-over
   activates a new instance, reconciles, writes the mark record closed, and publishes no replay floor. Then the status
   is `Status::Refused(Error::Closed)`, and each request and each start refuses with `Error::Closed` before it writes.
   A restore keeps the store closed. `driver.reopen(now)` serves it again. `driver.import` is a restore that checks the
   closed mark and the journal head of the stream first.

A stale primary commit or expiry returns `Superseded`, and the driver stops with `Error::Superseded`. Keep the
original identity of each uncertain operation. A journal write that returns `JournalWrite::Conflict` reads the new
entries of the peers, and appends again at the new head. A read that gives no new entry syncs first, because a peer
can have an accepted append that awaits its sync. A conflict with no new entry after that sync is a change of
instance, so the driver stops with `Error::Superseded`.
A queued submission receives `Outcome::Unknown` when a new start or restore retires its queue.
Submissions made after that request wait for the new activation. Status reads can cross activation.

The driver runs one operation at a time, a start first. A stamp (`driver.allocate()`,
`driver.allocate_after(previous)`) carries the identity that the journal reserved at the start, so a commit writes
no floor entry. A commit goes through these effects:

1. For an anchor change: one commit that writes the held turn of each owner (`Kind::Turn`). A turn of a peer gives
   its help, or `Outcome::Conflict` while the peer can still commit.
2. For an anchor change: a read of the new journal entries, then two checks with no effect. A change that a peer
   overtook gives `Outcome::Conflict`. The end of the last sign-in method or administrator binding gives
   `Outcome::Refused(Error::LastAnchor)`. For a new record of a key that can name a record again, such as a
   grant or a passkey: a read of its dead-version record (`Kind::Ended`). A version at or below it gives
   `Outcome::Conflict`, and the commit compares the record. The commit that ends such a key writes the record.
3. The end entry and one sync.
4. The conditional commit checks the instance. It also reads and advances each owner turn of the change. For a proposal with a deadline, it also checks the binding's clock in the write.
   A reading that can reach the deadline gives `Commit::Expired`. The driver makes any required void durable before reporting the refusal.
5. After an accepted commit: the creation entry and a sync, then the answer. An anchor commit with no consumption
   also carries an intent of `Effect::Journal`. One commit of the driver ends the owner turns and the intent after
   the creation entry.
6. After a conflict, or the outcome record of another request: the void of the end entry and a sync, then the
   answer, and one commit that ends the owner turns.

A start refuses with `Error::Restored` (`Status::Refused`) when the journal shows a commit that the store lost: a
later write of the mark record, or the creation entry of an anchor with no end that the store lacks. After each write
of the mark record, the driver appends a floor entry of `Kind::Mark` with the number of the write. A crash loses no
commit, so a start after a crash serves. Then call `driver.restore(now)`.

Limit: a start cannot detect a restore of a snapshot that is newer than the last write of the mark record, when only
commits with no creation entry, such as an unlink or a renewal, followed the snapshot. The journal holds no proof that
such a commit landed, so its loss looks the same as a crash before the commit.

`driver.cancel(ticket)` ends an operation that waits. The operation in progress runs to its commit or its refusal,
and it gives no answer. The driver moves the mark of the mark record after each start, on `driver.advance(now)`, and
after `ADVANCE_AT` entries, so the journal after the mark stays under `JOURNAL_ENTRIES_MAX` entries. A start that
finds a longer journal refuses with `Error::Long`. The mark passes only the entries of the operations that finished:
it stays before each entry of an operation that holds an owner turn, and the move of the mark gives that turn its
help.

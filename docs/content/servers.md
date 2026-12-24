# Run several servers on one store

Several application servers can each run a commit driver on one store. Each server commits directly to the store,
and no application service orders their writes. A server that starts or restarts leaves its peers serving.

This page gives the setup, the behavior that changes when servers share a store, the recovery of a lost reply, the
upgrade from the single-driver contract, and the cost of each shared operation. [Storage contract](storage.md) gives
the primitives, and [The commit driver](restore.md#the-commit-driver) gives each effect of the driver.

## Start a server

Each server makes its own driver on its own handle of the binding, with its own random generator. The generator gives
the driver an identity, so the internal operations of two drivers never share an identity.

An [`Auth`](quickstart.md) does these steps for each driver of its pool (`Builder::drivers`). Each driver of the pool
is a server of this page in one process, with its own handle and a generator that the root derives. Several
processes with one `Auth` each, on one store and one custody of the site secret, serve one site.

1. Make the driver: `Driver::new(profile, limits, &mut random)`.
2. Call `driver.start(now)`, then `driver.run(&mut binding).await`. `driver.status()` gives
   `Status::Serving`.
3. Submit, look up, and recover operations on this driver only. A driver is not shared between servers.
4. At a binding with a clock record (`Clock::Record`), call `driver.raise_clock(now)` at least once in each
   `store::CLOCK_PERIOD` ([A store with no clock in its write](storage.md#a-store-with-no-clock-in-its-write)).
   Each server raises the record, so the deadlines hold while one server runs.

The start reads the installed instance (`Store::instance`) and the replay floor:

| The store | The start |
| --- | --- |
| The floor names the installed instance | Joins it with no write of an instance. Each peer keeps serving |
| No instance yet, or no floor: a new store, or a store that lost its state | Activates a new instance (`Store::start`), reconciles, and publishes the floor |
| The floor names an earlier instance: an activation or a restore did not finish | Activates a new instance, which fences the worker before it, and resumes its recorded recovery |

Two starts during one recovery fence each other. Each one resumes from the durable progress of the other, so the
recovery ends when the starts stop. After a restore of a snapshot, call `driver.restore(now)` on one server. Its new
instance fences the other servers: their next commit gives `Outcome::Unknown`, and the driver stops with
`Error::Superseded`. Call `driver.start(now)` on each of them. Each one joins the restored store.

## What changes when servers share a store

- **A crash of one server.** The next start of that driver settles the work of the operation that the crash cut: it
  finishes or retires its owner turn, writes its creation entry, or closes and voids a change that did not commit. A
  new driver of a server that lost its process knows no earlier operation, so its peers settle that work.
- **Anchor changes of one owner.** An anchor change, such as an enrollment or the removal of a passkey, holds the turn
  of each owner of its anchors (`Kind::Turn`). A second change of the same account on any server gets
  `Outcome::Conflict` while the first one holds the turn. An account name is an owner of turns too, so a second claim
  of one name by another account conflicts in the same way ([Manage accounts](accounts.md#the-model)). Under its turns
  and before its journal entry, the change reads each record that it creates: a record that another commit made first
  gives `Outcome::Conflict` with no entry, so a restore can complete each change that a crash left in doubt. Propose it again. The last-anchor check reads the journal
  under the turn, so two servers cannot remove the last two sign-in methods of one account.
- **A stopped holder.** A turn whose change committed, or whose operation recovery closed, gets help at once. A held
  turn of a change that did not commit gets help after `TURN_PATIENCE` (30 seconds) after the latest audit time of
  the change: the helper retires the turn, so the commit of the change refuses, and voids the change. A slow change
  that a helper retires refuses, which is safe.
- **Stamps.** Each driver gives values as stamps (`Stamp`): its own clock and the identity that the journal reserved
  at its start. No two starts share an identity, so no two stamps are equal, also after a restore. A stamp needs no
  I/O and never refuses. `driver.allocate()` gives a stamp for a new record or a serial.
  `driver.allocate_after(previous)` gives a stamp for the next version of a record. `previous` is the version that a
  read gave, or `None` for no record. The stamp is above it, also when a peer or another driver of the pool wrote it.
  `stamp.version(owner)` gives the version of the write. `driver.observe(&version)` raises the clock above a version
  that a proposal read, such as the dead version of a key before a new record of it.
- **A record that a key names again.** A grant, an agent identity, or an anchor such as a passkey can name a record
  again after its end. The commit that ends such a key also writes its dead version to a small record of the key
  (`Kind::Ended`). A new record of the key reads that record, and its commit compares it, so it needs a version above
  the dead version also when a peer ends the key in between. A lower version gives `Outcome::Conflict`, and the next
  allocation is above it.
- **A rule change of a stored policy.** Each decision of a [stored policy](policy.md#change-the-rules) reads the
  policy record. After a rule change on one server, the first decision of each other server refuses, and its next
  operation loads the new rules. No server decides by rules that a change replaced.
- **The mark.** A move of the mark passes no entry of an operation that holds a turn. An end entry of a peer that
  holds the mark at two moves of the mark, at least `TURN_PATIENCE` apart, belongs to a server that stopped: that
  move closes the operation and voids its entry.

## Recover a lost reply

A server that loses the reply of a commit, or a peer that takes the request after it, recovers the original
operation. A status read never closes an operation, so only recovery gives a fresh-attempt answer.

1. Before the submission, take the recovery handle: `let handle = driver.handle(&proposal)?`. Keep it where a peer
   can read it, for example in the state of the client. It holds the operation identity, its request binding, the
   instance, and the audit time, and no secret.
2. After `Outcome::Unknown`, call `driver.recover(handle, now)`, then `driver.run(&mut binding).await`, and take
   `Answer::Recovered(result)` with `driver.take(ticket)`. `driver.commit(&mut binding, proposal, plan, now)` does
   both steps for you, and gives the recovered result as an `Outcome`.

| `Recovered` | Meaning | The caller |
| --- | --- | --- |
| `Committed(receipt)` | The operation committed. The driver wrote its owed creation entry first. The receipt has no artifact | Answer from the stored state |
| `Fresh` | The operation never committed, and it never commits: recovery wrote a closure at its outcome key, and voided its entries | Start the request again with a fresh identity |
| `Refused(error)` | The identity holds the outcome of another request | Refuse the request |
| `Unknown` | A restore or an activation changed the instance after the handle, or the retention of the outcome record (`retention.outcome`) after the handle time can have ended | Keep the operation in doubt |

A closed operation never commits: each later copy of its commit finds the closure in the atomic commit check and
gives `Outcome::Refused(transition::Error::Closed)`, whose recovery is `Restart`. A lookup of a closed operation gives
`Lookup::Refused(transition::Error::Closed)`.

## Upgrade from the single-driver contract

A store that the single-driver contract wrote needs no migration. Its replay floor names its last instance.
The new driver joins that instance and reserves its own identity for stamps.

For a binding:

1. Implement `Store::instance`: the installed number, with no write, or `Instance(0)` before the first start. A
   stopped handle serves again after it ([Write a storage binding](storage-binding.md)).
2. Stop only the handle of an error, unless the handles share one writer. A failed sync stops each handle.
3. Run the conformance suite. The case `Servers` runs two drivers on two clones of the binding.

For an application:

1. Give `Driver::new` a random generator: `Driver::new(profile, limits, &mut random)`.
2. Call `driver.allocate()` with no kind. Give `driver.allocate_after(Some(&previous))` the current version of a record
   that a commit writes again. Write each stamp in a form with `Stamp::to_bytes` or `Stamp::to_cbor`.
3. Expect a start to join: it writes no instance, and it reconciles only an activation.
4. Map `transition::Error::Closed` to its recovery, `Restart`.
5. Replace a fresh attempt after a missing receipt with `driver.recover(handle, now)`.

## Upgrade to tagged account names

The key of a [name record](accounts.md#the-model) and of a provider pair record holds an HMAC-SHA256 tag. A server from
before the tag finds no such record, so it can give the name to a second account. Stop each earlier server before the
first start of a new one. The new servers read both forms: a name gets the tag at its next rename.

## Cost of each shared operation

| Operation | Primary store | Journal |
| --- | --- | --- |
| A start that joins | Read the instance, replay floor and mark. Read each anchor with no end that the journal created after the mark. Then move the mark as below | Read the entries after the mark. Reserve the start identity with one read, one append and one sync. Then move the mark as below |
| A commit with no journal entry, such as a sign-in | One commit, as with one driver | None |
| A commit with an end entry, such as a revocation or a renewal | One commit, as with one driver | The appends and one sync, as with one driver. After a conflict: a read of the new entries, a sync when the read gives none, and a read of the turn or the outcome record before the next append |
| A new record of a key that can repeat | One read of its dead-version record, and one commit that compares it | None |
| An end of a grant, an agent identity, or an anchor | One more write, of the dead-version record, in the same commit | As with one driver |
| An anchor change | The reservation of the turns, the commit, and one commit that releases the turns and the journal intent | One read of the new entries, then the entries as with one driver |
| A lookup | One read of the outcome record, and one range read of the intents of the operation after a receipt | One read of the new entries after a receipt |
| A recovery | At most one read, one range read, and one commit | At most one append and one sync |
| A move of the mark | Read the turns by range and the records that the journal entries name. Commit the mark if it advances | Read entries after the head. If a counter floor stops the move, append each current floor again and sync once. After the mark commit, append the mark write number and sync |

The [commit driver](restore.md#the-commit-driver) keeps the newest floor of each counter after the mark.
The repeated floors let the mark pass the older entries. The mark write number lets a later start detect a lost mark.
The [PostgreSQL measurement](postgresql.md#cost-of-a-join) includes these writes and the site reads that follow the start.

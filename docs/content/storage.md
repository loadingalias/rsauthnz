# Choose a store

rsauthnz keeps no state of its own. Your application gives `Auth` a store, and each sign-in, grant, and revocation is
one commit in it.

| Store | Use it for |
| --- | --- |
| [PostgreSQL](postgresql.md) 15 or later | Production, for one site or for many tenants |
| [A directory](site.md#the-store) | The program of one site on one server, with no database |
| [Memory](memory-binding.md) | Tests and examples. A restart loses its state |
| [Your own binding](storage-binding.md) | Production on another database |

## What a store guarantees

- **One atomic commit.** It checks each record that the decision read, and also each record that was absent. Then it
  writes the changes, the audit record, and the outcome record together. Snapshot isolation is too weak for this.
- **A durable answer.** A commit that returned survives a crash. After a failed call, the outcome is unknown. The store
  never repeats a write by itself, because the library looks up the outcome.
- **A restore that revives nothing.** A restore journal records the end of each credential and grant. It is outside the
  failure domain of the snapshots. A restore ends each session ([Restore a store](restore.md)).
- **Bounded reads.** Each operation reads a few keys, or one page under one key prefix. No request scans the store.

A binding states its guarantees in a [`Declaration`](../../src/store/mod.rs). The build of an `Auth` refuses isolation
that is too weak.

## What the store holds

[`Kind`](../../src/store/mod.rs) lists each kind of record. Some records name a person, such as the name record and the
name of a passkey. [Erase an account](accounts.md#erase-an-account) states where such data stays, and when it goes.

The site removes its ended records itself, such as sessions, challenges, and old audit records. Once in each minute, a
request first removes at most 256 records of each kind. While more remain, the next requests continue. You need no cleanup job.

You choose two times when you make the store:

| `Retention` | Choose it from |
| --- | --- |
| `audit` | How long you must show who did what. A [receipt](receipts.md) and a feed of [events](events.md) also read this log |
| `outcome` | How long a server can look up the result of a request after a lost reply, such as one day |

## Read the audit log

Each commit writes one audit record: who acted, for which owner, the action, the time, each changed record, the cost, and
each security event. An operation of an agent also has each permission that it used, and the digest of its
[short secret](short-secret.md). The records have the order of the commits, also across a restart and a move.

```rust
use core::num::NonZeroUsize;

use rsauthnz::store;

let limit = NonZeroUsize::new(100).ok_or("a limit")?;
let page = store::settled(&mut auth.store(), cursor.as_ref(), limit).await?;
if page.gap {
    alert("the audit log lost records after the cursor");
}
for (_, record) in &page.records {
    archive(&record.data);
}
let cursor = page.records.last().map(|(key, _)| key.clone()).or(cursor);
```

- Start with no cursor. To start at the present instead, take the cursor from `store.settle(None)`.
- Keep the cursor after you kept the page. Such a reader skips no record, also when several servers commit at one time.
- `page.gap` is true when the record of the cursor is gone: its retention ended, or a restore lost it. Then read the
  current state again.
- [`store::audit_record`](../../src/store/mod.rs) gives the CBOR form of `record.data`.

To send each change to another service, use [security events](events.md). To answer who had access at an earlier time, use
[the history of the grants](grants.md#find-who-had-access-at-a-time).

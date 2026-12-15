# Store the authority in PostgreSQL

`rsauthnz-postgres` is the official storage binding: each primitive of the [storage contract](storage.md) on
PostgreSQL 15 and later. It uses the owned client `rspostgres`, with TLS and SCRAM-SHA-256 with channel binding, so no
C enters the closure. The crate is not published yet.

The binding passes each case of the [conformance suite](conformance.md) on PostgreSQL 15 and 19, and an authority
[export](export.md) moves between it and the memory binding. It declares no crash injection, so the suite skips its 4
crash cases (`LostResponse`, `FailedSync`, `CrashPoints`, and `RestoreCompletions`). Kills of the real database and
process at each commit point give that evidence on Linux, and that evidence is not recorded yet.

## Set up the two databases

The records live in the store database. The restore journal and the store instance number live in a second database,
in another failure domain: a restore of a snapshot of the store database must not also restore the journal
([Restore journal](restore.md)). Put the journal database on another host or cluster, with its own backups.

1. Make a role for the binding in each database. The client accepts only SCRAM-SHA-256 over TLS.
2. Make one bounded pool for each database. Each store of a server takes its connections from these two pools, so a
   store owns no connection.
3. Run `migrate(&store_pool, &journal_pool)` once before the first start of a server. It makes the tables and the
   indexes. Each statement is idempotent.
4. Make one `Postgres` handle for each store, and give each driver of a server its own clone of it.

This example is the rustdoc example of `rsauthnz_postgres`, and `cargo xtask test` compiles it:

```rust
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::sync::{Arc, Mutex};

use rscrypto::ChaCha20Rng;
use rsauthnz::store::{Capacity, Retention};
use rsauthnz_postgres::{Error, Postgres, Settings, migrate};
use rspostgres::tokio::Connector;
use rspostgres::{ChannelBinding, Entry, Limits, Password, Pool, Tls};

/// The pool of the connections to `database` at `address`, with at most 16 connections.
fn pool(address: SocketAddr, database: &str, tls: Tls, password: Password, random: ChaCha20Rng) -> Arc<Pool<Connector>> {
    let connect = Connector {
        address,
        tls,
        server: "db.example.com".into(),
        user: "auth".into(),
        database: database.into(),
        password,
        entry: Entry::Request,
        channel_binding: ChannelBinding::Required,
        limits: Limits::default(),
        random: Mutex::new(random),
    };
    Pool::new(connect, NonZeroUsize::new(16).expect("not zero"))
}

/// The binding of the store of `tenant`.
async fn binding(
    store: Arc<Pool<Connector>>,
    journal: Arc<Pool<Connector>>,
    tenant: &str,
) -> Result<Postgres<Connector>, Error> {
    migrate(&store, &journal).await?;
    let settings = Settings {
        store: tenant.into(),
        // The `maxerror` of chrony on the database host, with a margin.
        clock_bound: Duration::from_millis(50),
        journal: "journal.example.com/auth_journal".into(),
        failure_domain: "another cluster with its own backups".into(),
        // A year of audit, and a day to resolve a lost response.
        retention: Retention {
            audit: Duration::from_secs(365 * 86_400),
            outcome: Duration::from_secs(86_400),
        },
        signatures: Capacity {
            records_max: 1 << 20,
            share_max: 4_096,
            shards: NonZeroUsize::new(64).expect("not zero"),
        },
    };
    Ok(Postgres::new(store, journal, settings))
}
```

## Settings

| `Settings` field | Meaning |
| --- | --- |
| `store` | The name of the store. Each row of the store holds it |
| `clock_bound` | The most that `clock_timestamp()` of the store database can differ from the true time. It has no default. Read it from the clock service of the host, such as the `maxerror` of chrony or the ClockBound daemon of AWS, and add a margin. A bound below the true error lets a commit land after its deadline |
| `journal` | Where the journal database is. The declaration states it |
| `failure_domain` | Why the journal database is outside the failure domain of the snapshots of the store database |
| `retention` | How long the store keeps the audit record and the outcome record of each commit |
| `signatures` | The capacity of the replay records of HTTP message signatures |

## Many stores

A server of many tenants gives each tenant its own store, with its own name. The stores share one set of tables,
and the name of the store is the first column of each primary key. So 100,000 stores add rows, not relations: the
catalog, its caches, and `pg_dump` stay small. One schema for each store would add a table and its indexes for each
store, which slows the catalog, autovacuum, and each new connection.

## What a commit does

Each commit is one transaction at READ COMMITTED, in 5 round trips: begin, lock, read, write, and commit. A commit
with a deadline, or one that writes a replay record, reads the clock in one more round trip.

1. One statement takes an advisory lock on each key that the commit reads or writes, absent keys included, in a fixed
   order. The lock of the store instance number comes first and is shared, so a start waits for each commit. Two
   commits never deadlock, and two commits with disjoint keys never wait for each other.
2. One query reads each key, the outcome record, and the instance number.
3. The binding checks the instance, the outcome record, and each dependency. It reads `clock_timestamp()` after
   them for a deadline.
4. One statement removes and writes each record. Then the transaction commits.

SERIALIZABLE isolation is not used. PostgreSQL tracks the reads of a serializable transaction by index page, so it
can abort one of two commits whose keys only share a page. The contract forbids that: two charges of two budget
windows must both commit.

The bounds of the declaration are `RECORD_BYTES_MAX` (1,000,000 bytes, so one row fits a message of the client),
`COMMIT_ITEMS_MAX` (4,096 records), and `COMMIT_BYTES_MAX` (1 GiB, the largest message of PostgreSQL).

## Restore a snapshot

A restore of the store database follows the [restore journal](restore.md) rules:

1. Stop each server of the store.
2. Raise the instance number in the journal database:
   `UPDATE rsauthnz_journal_head SET instance = instance + 1 WHERE store = $1 RETURNING instance`.
3. Restore the rows of the store in the store database. Then set the row with the empty key to the new number, as 8
   bytes big-endian, in the same transaction.
4. Start one server. Its driver reads the journal and reconciles the store before it serves.

A commit of an earlier start then refuses with `Commit::Superseded`.

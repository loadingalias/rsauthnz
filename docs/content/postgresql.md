# Store the authority in PostgreSQL

`rsauthnz-postgres` is the official storage binding: each primitive of the [storage contract](storage.md) on
PostgreSQL 15 and later. It uses the owned client `rspostgres`, with TLS and SCRAM-SHA-256 with channel binding, so no
C enters the closure. The crate is not published yet.

The binding passes the applicable cases of the [conformance suite](conformance.md) on PostgreSQL 15 and 19.
An authority [export](export.md) moves between it and the memory binding.
The suite skips four cases because the binding cannot inject crashes.
These cases are `LostResponse`, `FailedSync`, `CrashPoints`, and `RestoreCompletions`.
A separate [crash recovery test](#crash-recovery) stops the writer and the database.

## Set up the two databases

The records live in the store database. The restore journal and the store instance number live in a second database,
in another failure domain: a restore of a snapshot of the store database must not also restore the journal
([Restore journal](restore.md)). Put the journal database on another host or cluster, with its own backups.

If your TLS client used `roots: &roots`, set `trust: rsnetwork::tls::Trust::Roots(&roots)` in `ClientOptions`.
The client trusts only the certificates you supply.
To keep the default key exchange and cipher suites, set `profile: rsnetwork::tls::Profile::default()`.
The `rspostgres::tokio` example shows the complete configuration.

1. Make a role for the binding in each database. The client accepts only SCRAM-SHA-256 over TLS.
2. Make one bounded pool for each database. Each store of a server takes its connections from these two pools, so a
   store owns no connection.
3. Run `migrate(&store_pool, &journal_pool)` once before the first start of a server. It makes the tables and the
   indexes. Each statement is idempotent.
4. Make one `Postgres` handle for each store, and give each driver of a server its own clone of it.

`Postgres::new` uses the system random generator once to make a secret SipHash key for record lookups.
Clones use the same key. The key stays in memory.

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

### Cost of a join

Keep one `Auth` for each active tenant. Reuse it across requests. The test built 1,000 sites in sequence.
The idle sites shared two open connections, one per database. Each pool had a limit of eight connections.
Concurrent requests can use more connections up to each pool limit.

The release build ran on an Apple M1 Pro with macOS 27.2.1 on 2026-12-15. Each site had one driver,
an ML-DSA-65 + ECDSA P-256 issuer and an authorization policy. The bridge had one client, one redirect,
one resource and one scope. The custody held the site secret and issuer handle in memory.
The test joined the existing site once before it timed subsequent joins.

| Binding | Time to build one `Auth` | What the measurement includes |
| --- | --- | --- |
| Memory | 45.0 µs (Criterion estimate, 30 samples) | The idle `Auth` held 25,516 heap bytes. The store and custody stayed live when the measurement dropped the `Auth` |
| PostgreSQL 19.0 | 1.98 ms (median of 101 joins) | Two databases in one local cluster, TLS over loopback, warm pools and `fsync` on |

The memory measurement rose to 30,104 bytes with 32 clients, the bridge limit. Each client had one redirect.
Allow for the size of your configuration. The memory figure excludes the database pools and the records of each store.

PostgreSQL executed 25 statements in 25 round trips. The [driver start](servers.md#cost-of-each-shared-operation)
took 20 trips. The site added five reads. The 12 journal trips included four appends.

| Work | Store trips | Journal trips | Journal appends |
| --- | ---: | ---: | ---: |
| Read the instance, replay floor, mark and journal entries | 2 | 3 | 0 |
| Reserve the start identity | 0 | 3 | 1 |
| Move the mark | 6 | 6 | 3 |
| Open the site | 5 | 0 | 0 |

The mark update repeated two counter floors and recorded the mark write number. The site read the check value
of the site secret and the issuer record together. It then read the policy version, sign-in floor and
command-line interface (CLI) authority. The CLI authority had no record, so the site also checked for an
administrator binding.

This run measures local cost. Production deployments need separate failure domains for the databases.
Network latency and work since the last mark can increase the join time.

## What a commit does

Each commit is one transaction at READ COMMITTED, in 5 round trips: begin, lock, read, write, and commit. A commit
with a deadline, or one that writes a replay record, reads the clock in one more round trip.

1. One statement takes an advisory lock on each key that the commit reads or writes, absent keys included, in a fixed
   order. The lock of the store instance number comes first and is shared, so a start waits for each commit, and a
   commit that begins meanwhile waits for the start. Two commits never deadlock, and two commits with disjoint keys
   never wait for each other.
2. One query reads each key, the outcome record, the instance number, and the last key of the
   [audit log](storage.md#read-the-audit-log). It runs after the locks, so it sees each commit that ended before them.
3. The binding checks the instance, the outcome record, and each dependency. It reads `clock_timestamp()` after
   them for a deadline.
4. One statement removes and writes each record. Then the transaction commits.

`Store::settle` reads the last key of the audit log. For a new record, it then waits for each commit that is in flight at
that time. Each commit holds a lock of its own for this, and the reader finds the locks in `pg_locks`. No commit waits
for a reader. PostgreSQL ends a commit that stays idle for 5 seconds. Thus a server that stops in a commit delays
the readers, a start, and the commits of the same keys for 5 seconds at most.

SERIALIZABLE isolation is not used. PostgreSQL tracks the reads of a serializable transaction by index page, so it
can abort one of two commits whose keys only share a page. The contract forbids that: two charges of two budget
windows must both commit.

The bounds of the declaration are `RECORD_BYTES_MAX` (1,000,000 bytes, so one row fits a message of the client),
`COMMIT_ITEMS_MAX` (4,096 records), and `COMMIT_BYTES_MAX` (1 GiB, the largest message of PostgreSQL).

## Crash recovery

A journal append commits before it returns. The next `sync` checks the store instance.
If the writer stops after the store commit and before the creation entry, a lookup can return `Unknown`.
Use the original handle to [recover the lost reply](servers.md#recover-a-lost-reply). Do not submit the enrollment again.

The durability test stops the writer and PostgreSQL at nine points during two enrollments.
It stops after the first receipt and the reservation. It stops after each of two journal appends and each sync.
It also stops after the store commit, the release, and the final receipt.
It checks the records and replays the journal before the driver can repair the store.
It then checks the receipts, recovers an interrupted enrollment, and restores the sign-in methods from the journal alone.

On 2026-12-16, PostgreSQL 15.20 and 19.0 passed all nine points on each Linux host.
Debian 12 ran on x86_64. Ubuntu 26.04 ran on aarch64. Both used ext4 on disk.
All acknowledged sign-in methods survived. Each journal replay succeeded, and the driver served again.
On Debian, a test build that acknowledged an uncommitted journal write failed at the first receipt.

The test uses two databases in one cluster. It covers process crashes with `fsync=on` and `synchronous_commit=on`.
It does not cover a power loss or the loss of a host. Use separate failure domains in production.

To repeat the test on Linux, install PostgreSQL 15 and 19 in `/usr/lib/postgresql/<version>/bin`.
Use a disk directory for `TMPDIR`. Run the command as a non-root user from the repository root.

```sh
TMPDIR=/var/tmp cargo xtask test -p rsauthnz-postgres --test conformance --run-ignored only \
  -E 'test(acknowledged_anchors_survive_each_commit_point)' --success-output immediate
```

The test prints each server version and each stop point. Check for one passing test and nine points per version.

## Restore a snapshot

A restore of the store database follows the [restore journal](restore.md) rules:

1. Stop each server of the store.
2. Raise the instance number in the journal database:
   `UPDATE rsauthnz_journal_head SET instance = instance + 1 WHERE store = $1 RETURNING instance`.
3. Restore the rows of the store in the store database. Then set the row with the empty key to the new number, as 8
   bytes big-endian, in the same transaction.
4. Start one server. Its driver reads the journal and reconciles the store before it serves.

A commit of an earlier start then refuses with `Commit::Superseded`.

## Delete old journal entries

The journal database keeps each entry until you delete it, and an entry can hold a name or a public key. A restore needs
only the entries after the low-water mark of its snapshot.

1. Start a server, because each start moves the mark of the store. Then take a snapshot.
2. Delete the snapshots that you do not keep, such as each one from before an [erasure](accounts.md#erase-an-account).
3. In the oldest snapshot that stays, read the mark:
   `SELECT data FROM rsauthnz_record WHERE store = $1 AND key = '\x15'`. The data is a CBOR array. Its second item is
   the sequence of the mark.
4. In the journal database, delete each entry up to that sequence:
   `DELETE FROM rsauthnz_journal WHERE store = $1 AND sequence <= $2`. Keep the row of `rsauthnz_journal_head`.

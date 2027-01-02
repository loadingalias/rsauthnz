# Store a site in PostgreSQL

`rsauthnz-postgres` keeps a site in PostgreSQL 15 or later. It uses two databases:

- **The store database** holds the records.
- **The journal database** holds the [restore journal](restore.md) and the number that excludes old servers. Put it on
  another host or cluster with its own backups, so that no failure loses both databases.

The [site program](site.md#use-postgresql) needs only step 1 below. Its host file names both databases.

## Connect a site

1. Make a role for the site in each database, with a SCRAM-SHA-256 password. It needs `CREATE` on the schema for the first
   start of each release, which makes the tables. The server needs a TLS certificate for its host name.
2. Use Rust `nightly-2026-12-19`. For a [site on Tokio](crates.md#add-postgresql-or-rsnetwork), add these dependencies to `Cargo.toml`.

   ```toml
   [dependencies]
   rsauthnz = { version = "0.1.0", features = ["native-custody"] }
   rsauthnz-postgres = { version = "0.1.0", features = ["tokio"] }
   ```

3. Connect to both databases. Give the store to the `Auth` of each server.

   ```rust
   use core::num::NonZeroUsize;
   use core::time::Duration;

   use rsauthnz::auth::Auth;
   use rsauthnz::store::{Capacity, Retention};
   use rsauthnz_postgres::{Database, Password, Postgres, Settings};

   let database = |host: &str, name: &str, password: Password| Database {
       host: host.into(),
       port: 5432,
       database: name.into(),
       user: "auth".into(),
       password,
   };
   let settings = Settings {
       store: "example".into(),
       // The `maxerror` of chrony on the host of the store database, with a margin.
       clock_bound: Duration::from_millis(50),
       journal: "journal.example.com/auth_journal".into(),
       failure_domain: "another cluster with its own backups".into(),
       retention: Retention {
           audit: Duration::from_secs(365 * 86_400),
           outcome: Duration::from_secs(86_400),
       },
       signatures: Capacity::default(),
   };
   let store = database("db.example.com", "auth", Password::new(store_password)?);
   let journal = database("journal.example.com", "auth_journal", Password::new(journal_password)?);
   let store = Postgres::connect(store, journal, None, settings).await?;
   let drivers = NonZeroUsize::new(8).ok_or("no driver")?;
   let auth = Auth::builder("https://app.example", "Example").drivers(drivers).build(store, &custody, clock).await?;
   ```

`None` trusts the certificate authorities of the operating system. For another one, give its certificates in PEM. Each database
gets a pool of at most 16 connections. For other pools, or for rsasync, use
[`Postgres::new`](../../rsauthnz-postgres/src/lib.rs) and `migrate`.

| `Settings` | Choose it from |
| --- | --- |
| `store` | The name of the site. Each row holds it |
| `clock_bound` | The largest error of the clock of the store database. Read it from the clock service of that host, such as chrony or the ClockBound daemon of AWS, and add a margin. With a bound that is too small, a commit can land after its deadline |
| `journal`, `failure_domain` | Where the journal is, and why a loss of the store cannot reach it. They are notes for your operators |
| `retention` | [How long you need the audit and outcome records](storage.md#what-the-store-holds) |
| `signatures` | The signed requests of agents that arrive in one [replay window](http-signatures.md#the-replay-store): in total, and for one agent. With more shards, the requests wait less for each other |

## Serve many tenants

Give each tenant its own store name and its own `Auth`: `store.tenant(settings)` gives the store of another tenant. The tenants
share the tables and the two pools, so a new tenant adds rows and no table. Keep the `Auth` of each active tenant, and use it for all its requests:

- An idle `Auth` holds 25,516 bytes of heap, and 30,104 bytes with 32 clients of a bearer bridge.
- The build on an existing store takes 25 round trips. It took 2.0 ms at the median with both databases on the same
  machine. The latency of your network adds to each trip.

## Restore a snapshot

1. Stop each server of the store, and wait 5 seconds. PostgreSQL then ends each transaction that a lost server left open.
2. Restore the store database from the snapshot. For one tenant of many, delete its rows of `rsauthnz_record` and insert
   the rows of the snapshot in one transaction. Never restore the journal database to an earlier state.
3. Continue with [step 3 of the restore](restore.md#restore-the-store). It applies the journal, and it excludes each earlier
   server.

## Replace a lost journal

Keep the store database. Stop each server and wait 5 seconds. Create an empty journal database and give the site role
`CREATE` on its schema. Update the journal connection. [Replace the lost journal](restore.md#replace-a-lost-journal)
for each affected site. Never restore the journal database from a backup.

## Fail over to a standby

1. Replicate both databases synchronously, or use storage that both hosts share. A standby with asynchronous replication can
   miss the last commits. A passkey that a person removed just before the failover then works again.
2. If the store database failed over to a standby that can miss commits, stop each server. Then continue with
   [step 3 of the restore](restore.md#restore-the-store).

The servers follow the DNS name of each database to its new primary, and they refuse a standby. A call to a host that is gone
fails after 30 seconds, and then the pool opens new connections.

## Delete old journal entries

The journal database keeps each entry until you delete it. An entry can hold a name or a public key, also of an erased
account. A restore needs only the entries after the mark of its snapshot.

1. Start a server, because each start moves the mark of the store. Then take a snapshot.
2. Delete each snapshot that you do not keep, such as each one from before an [erasure](accounts.md#erase-an-account).
3. Read the mark in the oldest snapshot that stays. The data is a CBOR array, and its second item is the sequence of the
   mark:

   ```sql
   SELECT data FROM rsauthnz_record WHERE store = $1 AND key = '\x15';
   ```

4. In the journal database, delete each entry up to that sequence. Keep the row of `rsauthnz_journal_head`:

   ```sql
   DELETE FROM rsauthnz_journal WHERE store = $1 AND sequence <= $2;
   ```

## What a commit costs

- A commit is one transaction in 5 round trips. A deadline or a replay record adds one trip to read the clock.
- Two commits wait for each other only when they use the same record. They never deadlock.
- A revocation, a grant change, and a new sign-in method also write to the journal database, and wait for it. A sign-in,
  a renewal of a session, and a sign-out do not.
- A server that stops inside a commit delays other work for at most 5 seconds. This is a commit of the same records, a
  start of a server, or a read of the audit log.

A commit holds at most 4,096 records, and a record holds at most 1,000,000 bytes.

## Tested versions

PostgreSQL 15 and 19 pass each case of the [conformance suite](storage-binding.md#run-the-conformance-suite) that applies.
PostgreSQL 15.20 and 19.0 also passed a crash test on Linux on 2026-12-29, on x86_64 and aarch64. The test stops the server
and PostgreSQL at nine points of two enrollments, and no acknowledged sign-in method was lost. It does not cover a loss of
power or of a host.

To repeat the crash test on Linux, install both versions in `/usr/lib/postgresql/<version>/bin`, and run it as a normal
user:

```sh
TMPDIR=/var/tmp cargo xtask test -p rsauthnz-postgres --test conformance --run-ignored only \
  -E 'test(acknowledged_anchors_survive_each_commit_point)' --success-output immediate
```

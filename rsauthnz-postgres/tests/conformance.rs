//! The PostgreSQL binding keeps the storage contract: the conformance suite passes on PostgreSQL 15, the oldest
//! supported release, and 19, the newest, and an authority export moves between it and the memory binding. Each test
//! starts a cluster of its own. The binding declares no crash injection, so the suite skips its 4 crash cases, and the
//! kills of the durability evidence take their place.
#![cfg(any(target_os = "macos", target_os = "linux"))]

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::ops::{Bound, RangeBounds};
use core::pin::pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use rsauthnz::store::journal::{Append, Body, Floor, Mark};
use rsauthnz::store::{
    Capacity, Commit, Declaration, Entry, Expiry, Import, Insert, Inserted, Installed, Instance, Journal, JournalWrite,
    Kind, Raise, Record, Retention, Sequence, Store, settled,
};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Key, Proposal};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_conformance::suite::{self, Case, Fault, Subject};
use rsauthnz_postgres::{Database, Error, Password, Postgres, Settings, migrate};
use rscrypto::ChaCha20Rng;
use rspostgres::tokio::{Client, Connector};
use rspostgres::{ChannelBinding, Limits, Param, Pool};
use tokio::time::timeout;

// `cfg(test)` marks the shared test modules as test code for Clippy.
#[cfg(test)]
#[path = "../../tests/passkey/authenticator.rs"]
#[expect(dead_code, reason = "the erasure uses a part of the test authenticator of the core")]
mod authenticator;
#[cfg(test)]
#[path = "../../tests/support/budget.rs"]
mod budget;
#[path = "../../tests/support/clock.rs"]
mod clock;
#[path = "../../rspostgres/tests/cluster/mod.rs"]
mod cluster;
#[path = "../../tests/support/credential.rs"]
#[expect(dead_code, reason = "the revocation uses the keys of the credential helpers")]
mod credential;
#[path = "durability/mod.rs"]
mod durability;
#[cfg(test)]
#[path = "../../tests/support/erasure.rs"]
mod erasure;
#[path = "../../tests/support/held.rs"]
#[expect(dead_code, reason = "the revocation reads no operation of the gate")]
mod held;
#[cfg(test)]
#[path = "../../tests/support/lost.rs"]
mod lost;
#[path = "../../tests/support/person.rs"]
mod person;
#[cfg(test)]
#[path = "../../tests/support/revocation.rs"]
mod revocation;
#[path = "../../bench/tenant.rs"]
mod tenant;
#[path = "tenants/mod.rs"]
mod tenants;
#[path = "../../tests/support/vault.rs"]
mod vault;

use cluster::{CA, Cluster, ECDSA, PASSWORD, tls};

/// The pool of the connections to `database` of the test cluster at `address`.
fn pool(address: SocketAddr, database: &str) -> Arc<Pool<Connector>> {
    let password = Password::new(PASSWORD.to_owned()).expect("an ASCII password");
    let connect = Connector {
        host: address.ip().to_string(),
        port: address.port(),
        tls: tls(CA),
        server: "server.test".into(),
        user: "postgres".into(),
        database: database.into(),
        password,
        entry: rspostgres::Entry::Request,
        channel_binding: ChannelBinding::Required,
        limits: Limits::default(),
        random: Mutex::new(ChaCha20Rng::from_seed([1; 32])),
    };
    Pool::new(connect, NonZeroUsize::new(8).expect("not zero"))
}

fn run<F: Future>(test: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build();
    runtime.expect("a runtime").block_on(test)
}

/// Runs `work` on a new connection to `database`, on a thread of its own: a control of the suite is not async.
fn sql<T: Send>(address: SocketAddr, database: &str, work: impl AsyncFnOnce(&mut Client) -> T + Send) -> T {
    let work = || {
        run(async {
            let pool = pool(address, database);
            let mut connection = pool.get().await.expect("a connection");
            work(&mut connection).await
        })
    };
    thread::scope(|scope| scope.spawn(work).join().expect("the control ran"))
}

/// The state of one binding that its handles share: the clock of the suite, and the restarts.
struct Control {
    address: SocketAddr,
    store: String,
    clock: Mutex<Reading>,
    restarts: AtomicU64,
}

/// A handle of the binding under test, with the controls of the suite. A restart stops each handle until it starts.
#[derive(Clone)]
struct Pg {
    binding: Postgres<Connector>,
    control: Arc<Control>,
    restarts: u64,
}

/// The parameter of a `bytea` that can be NULL.
fn bytes(bytes: &Option<Vec<u8>>) -> Param<'_> {
    bytes
        .as_deref()
        .map_or(Param::Null(rspostgres::Type::BYTEA), Param::Bytes)
}

/// A row of `rsauthnz_record`: key, version, end, data, shard, and share.
type Row = (Vec<u8>, Vec<u8>, Option<Vec<u8>>, Vec<u8>, Option<i64>, Option<Vec<u8>>);

fn settings(name: String, address: SocketAddr) -> Settings {
    Settings {
        store: name,
        clock_bound: Duration::from_millis(100),
        journal: format!("the database journal at {address}"),
        failure_domain: "the scratch cluster of the test".into(),
        // Two values, so the `Retention` case checks each record against its own.
        retention: Retention {
            audit: Duration::from_secs(2 * 86_400),
            outcome: Duration::from_secs(86_400),
        },
        // Small, so that the suite fills a shard and a share.
        signatures: Capacity {
            records_max: 256,
            share_max: 32,
            shards: NonZeroUsize::new(4).expect("not zero"),
        },
    }
}

/// The store `name` in the two databases of the test cluster at `address`, as `user` with the password of the tests.
async fn connect(address: SocketAddr, user: &str, name: &str) -> Result<Postgres<Connector>, Error> {
    let database = |database: &str| Database {
        host: address.ip().to_string(),
        port: address.port(),
        database: database.into(),
        user: user.into(),
        password: Password::new(PASSWORD.to_owned()).expect("an ASCII password"),
    };
    let settings = settings(name.into(), address);
    Postgres::connect(database("postgres"), database("journal"), Some(CA), settings).await
}

impl Pg {
    fn new(first: &Postgres<Connector>, name: String, address: SocketAddr) -> Self {
        let control = Arc::new(Control {
            address,
            store: name.clone(),
            clock: Mutex::new(Reading::new(Duration::ZERO, None, ReadingSource::Caller)),
            restarts: AtomicU64::new(0),
        });
        let clock = Arc::clone(&control);
        let binding = first
            .tenant(settings(name, address))
            .with_clock(move || *clock.clock.lock().unwrap_or_else(PoisonError::into_inner));
        Self {
            binding,
            control,
            restarts: 0,
        }
    }

    fn serving(&self) -> Result<(), Error> {
        (self.restarts == self.control.restarts.load(Ordering::SeqCst)).ok_or(Error::Stopped)
    }

    fn join(&mut self) {
        self.restarts = self.control.restarts.load(Ordering::SeqCst);
    }
}

impl Subject for Pg {
    type Snapshot = Vec<Row>;

    /// The binding declares no crash injection, so the suite never injects a fault.
    fn inject(&self, _: Fault) {}

    /// The loss of the process. Each commit that returned is durable in PostgreSQL.
    fn restart(&self) {
        self.control.restarts.fetch_add(1, Ordering::SeqCst);
    }

    fn snapshot(&self) -> Vec<Row> {
        let store = self.control.store.clone();
        sql(self.control.address, "postgres", async move |client| {
            let rows = client
                .query(
                    "SELECT key, version, \"end\", data, shard, share FROM rsauthnz_record WHERE store = $1",
                    &[Param::Text(&store)],
                )
                .await
                .expect("the rows of the store");
            rows.iter()
                .map(|row| {
                    let bytes = |column| row.get::<&[u8]>(column).map(<[u8]>::to_vec);
                    let maybe = |column| row.get::<Option<&[u8]>>(column).map(|bytes| bytes.map(<[u8]>::to_vec));
                    (bytes(0), bytes(1), maybe(2), bytes(3), row.get(4), maybe(5))
                })
                .map(|(key, version, end, data, shard, share)| {
                    let row = (key?, version?, end?, data?, shard?, share?);
                    Ok::<Row, rspostgres::Error>(row)
                })
                .collect::<Result<_, _>>()
                .expect("rows of the schema")
        })
    }

    /// The next instance at the journal first, then the snapshot and that instance in one transaction of the store.
    fn restore(&self, snapshot: &Vec<Row>) {
        let store = self.control.store.as_str();
        let next = sql(self.control.address, "journal", async move |client| {
            let rows = client
                .query(
                    "UPDATE rsauthnz_journal_head SET instance = instance + 1 WHERE store = $1 RETURNING instance",
                    &[Param::Text(store)],
                )
                .await
                .expect("the next instance");
            rows.get(0).expect("a started store").get::<i64>(0).expect("an int8")
        });
        sql(self.control.address, "postgres", async move |client| {
            let mut t = client
                .transaction(rspostgres::Isolation::Serializable)
                .await
                .expect("a transaction");
            t.execute("DELETE FROM rsauthnz_record WHERE store = $1", &[Param::Text(store)])
                .await
                .expect("the removal of the store");
            for (key, version, end, data, shard, share) in snapshot {
                let params = [
                    Param::Text(store),
                    Param::Bytes(key),
                    Param::Bytes(version),
                    bytes(end),
                    Param::Bytes(data),
                    shard.map_or(Param::Null(rspostgres::Type::INT8), Param::I64),
                    bytes(share),
                ];
                let insert = t.execute(
                    "INSERT INTO rsauthnz_record VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    &params,
                );
                insert.await.expect("a row of the snapshot");
            }
            let instance = next.cast_unsigned().to_be_bytes();
            t.execute(
                "INSERT INTO rsauthnz_record (store, key, version, data) VALUES ($1, '', '', $2) \
                 ON CONFLICT (store, key) DO UPDATE SET data = excluded.data",
                &[Param::Text(store), Param::Bytes(&instance)],
            )
            .await
            .expect("the instance");
            t.commit().await.expect("the restore");
        });
    }

    fn lose(&self, sequences: impl RangeBounds<Sequence>) {
        let bound = |bound: Bound<&Sequence>, unbounded: i64| match bound {
            Bound::Included(sequence) => sequence.0.cast_signed(),
            Bound::Excluded(sequence) => sequence.0.cast_signed() + if unbounded == 0 { 1 } else { -1 },
            Bound::Unbounded => unbounded,
        };
        let (low, high) = (
            bound(sequences.start_bound(), 0),
            bound(sequences.end_bound(), i64::MAX),
        );
        let store = self.control.store.as_str();
        sql(self.control.address, "journal", async move |client| {
            client
                .execute(
                    "DELETE FROM rsauthnz_journal WHERE store = $1 AND sequence BETWEEN $2 AND $3",
                    &[Param::Text(store), Param::I64(low), Param::I64(high)],
                )
                .await
                .expect("the loss of the entries");
        });
    }

    fn set_clock(&self, now: Reading) {
        *self.control.clock.lock().unwrap_or_else(PoisonError::into_inner) = now;
    }
}

impl Store for Pg {
    type Error = Error;

    fn declaration(&self) -> Declaration {
        self.binding.declaration()
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, Error> {
        self.join();
        self.binding.start(after).await
    }

    async fn instance(&mut self) -> Result<Instance, Error> {
        self.join();
        self.binding.instance().await
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, Error> {
        self.serving()?;
        Store::read(&mut self.binding, key).await
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], Error> {
        self.serving()?;
        self.binding.read_keys(keys).await
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, Error> {
        self.serving()?;
        self.binding.commit(proposal, instance).await
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, Error> {
        self.serving()?;
        self.binding.insert_replay(insert).await
    }

    async fn settle(&mut self, after: Option<&Key>) -> Result<Option<Key>, Error> {
        self.serving()?;
        self.binding.settle(after).await
    }

    async fn raise_clock(&mut self, latest: Duration) -> Result<Raise, Error> {
        self.binding.raise_clock(latest).await
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, Error> {
        self.serving()?;
        self.binding.candidates(kind, before, limit).await
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, Error> {
        self.serving()?;
        self.binding.remove(keys, before, instance).await
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, Error> {
        self.serving()?;
        self.binding.range(prefix, after, limit).await
    }
}

impl Journal for Pg {
    type Error = Error;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, Error> {
        self.serving()?;
        self.binding.append(append, instance).await
    }

    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, Error> {
        self.serving()?;
        self.binding.sync(instance).await
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, Error> {
        self.serving()?;
        Journal::read(&mut self.binding, after, limit).await
    }
}

impl Import for Pg {
    async fn install(&mut self, records: &[(Key, Record)]) -> Result<Installed, Error> {
        self.binding.install(records).await
    }

    async fn install_journal(&mut self, after: Mark, entries: &[Entry]) -> Result<Installed, Error> {
        self.binding.install_journal(after, entries).await
    }
}

/// The cluster of PostgreSQL `version` with its two databases and the schema, and a maker of bindings of new stores.
fn with_bindings<T: Send>(version: u32, test: impl AsyncFnOnce(&mut dyn FnMut() -> Pg) -> T + Send) -> T {
    let cluster = Cluster::start(version, ECDSA);
    let address = cluster.address();
    sql(address, "postgres", async |client| {
        client
            .execute("CREATE DATABASE journal", &[])
            .await
            .expect("the journal database");
    });
    // The suite takes more stack than a test thread has in a debug build.
    let test = move || {
        run(async {
            let first = connect(address, "postgres", "store").await.expect("the first store");
            let mut made = 0_u32;
            let mut make = || {
                made += 1;
                Pg::new(&first, format!("store-{made}"), address)
            };
            test(&mut make).await
        })
    };
    let result = thread::scope(|scope| {
        let thread = thread::Builder::new().stack_size(16 << 20).spawn_scoped(scope, test);
        thread.expect("a thread").join().expect("the test ran to its end")
    });
    drop(cluster);
    result
}

/// Contract: the binding passes each case of the conformance suite that its declaration selects, and the suite skips
/// only the 4 cases of crash injection.
fn conformance(version: u32) {
    let report = with_bindings(version, async |make| suite::run(make).await);
    assert!(report.failures.is_empty(), "{report}");
    let crashes = [
        Case::LostResponse,
        Case::FailedSync,
        Case::CrashPoints,
        Case::RestoreCompletions,
    ];
    assert_eq!(report.skipped.len(), crashes.len(), "{report}");
    assert!(crashes.iter().all(|case| report.skipped.contains(case)), "{report}");
}

/// Contract: an authority export moves from the binding to the memory binding, and back, with each case of the move.
fn moves(version: u32) {
    let (out, back) = with_bindings(version, async |make| {
        let out = suite::moves(&mut *make, || Memory::new(Schedule::None)).await;
        let back = suite::moves(|| Memory::new(Schedule::None), make).await;
        (out, back)
    });
    for report in [out, back] {
        assert!(report.failures.is_empty(), "{report}");
        assert!(report.skipped.is_empty(), "{report}");
    }
}

#[test]
fn postgresql_15_passes_the_conformance_suite() {
    conformance(15);
}

#[test]
fn postgresql_19_passes_the_conformance_suite() {
    conformance(19);
}

/// Contract: the servers of a first start can start together, and each one gets the store. After that, a server whose role
/// cannot make a table also starts.
#[test]
fn servers_that_start_together_get_the_store_and_a_later_role_needs_no_right_to_make_a_table() {
    let cluster = Cluster::start(19, ECDSA);
    let address = cluster.address();
    let change = |database: &str, statements: &[&str]| {
        sql(address, database, async |client| {
            for statement in statements {
                client.execute(statement, &[]).await.expect("a statement");
            }
        });
    };
    let role = format!("CREATE ROLE site LOGIN PASSWORD '{PASSWORD}'");
    change("postgres", &["CREATE DATABASE journal", &role]);
    let start = |user| run(connect(address, user, "store")).map(drop);
    assert!(start("site").is_err(), "the role cannot make the tables");
    thread::scope(|scope| {
        let servers: Vec<_> = (0..8).map(|_| scope.spawn(|| start("postgres"))).collect();
        for server in servers {
            server.join().expect("a server").expect("the store");
        }
    });
    start("site").expect("the store of the role");
}

#[test]
fn postgresql_19_keeps_an_erasure_also_after_a_restore() {
    with_bindings(19, async |make| erasure::journey(make()).await);
}

/// Contract: the PostgreSQL binding keeps the promises of the replacement of lost site keys.
#[test]
fn postgresql_19_replaces_the_lost_keys_of_a_site_also_after_a_restore() {
    with_bindings(19, async |make| lost::journey(make()).await);
}

/// Contract: the PostgreSQL binding keeps the promise of the revocation of an agent that asks.
#[test]
fn postgresql_19_ends_an_agent_that_asks_during_its_revocation() {
    with_bindings(19, async |make| revocation::journey(make()).await);
}

/// Contract: the PostgreSQL binding keeps the promise of the parallel operations of one budget.
#[test]
fn postgresql_19_commits_each_parallel_operation_of_one_budget_while_the_budget_has_room() {
    with_bindings(19, async |make| budget::journey(make()).await);
}

/// Contract: a commit on one server that took its position in the audit log and has not landed holds back a reader. No
/// other commit waits, also not while the reader waits. The reader then gives its record and the later one, so no cursor
/// passes a record that lands late.
#[test]
fn a_commit_in_flight_holds_back_the_reader_of_the_audit_log() {
    const WAIT: Duration = Duration::from_millis(100);
    with_bindings(19, async |make| {
        let mut held = make();
        let instance = held.start(Instance(0)).await.expect("a start");
        let (mut peer, mut reader) = (held.clone(), held.clone());
        let [(late, _), (early, _), (next, _)] = [b"a", b"b", b"c"].map(|name| {
            let registration = durability::key(Kind::Registration, name);
            durability::enrollment(name, registration, Some(name))
        });
        // The write of the commit waits for an open transaction that wrote its credential.
        let sessions = pool(held.control.address, "postgres");
        let (mut session, mut monitor) = (
            sessions.get().await.expect("a session"),
            sessions.get().await.expect("a session"),
        );
        let mut open = session
            .transaction(rspostgres::Isolation::ReadCommitted)
            .await
            .expect("a transaction");
        let (store, credential) = (held.control.store.clone(), durability::key(Kind::Credential, b"a"));
        open.execute(
            "INSERT INTO rsauthnz_record (store, key, version, data) VALUES ($1, $2, '', '')",
            &[Param::Text(&store), Param::Bytes(credential.as_bytes())],
        )
        .await
        .expect("the open write");
        let mut in_flight = pin!(held.commit(&late, instance));
        let mut waits = false;
        for _ in 0..100 {
            assert!(timeout(WAIT, &mut in_flight).await.is_err(), "the commit does not wait");
            let blocked = "SELECT 1 FROM pg_stat_activity WHERE wait_event = 'transactionid'";
            waits = !monitor.query(blocked, &[]).await.expect("the activity").is_empty();
            if waits {
                break;
            }
        }
        assert!(waits, "the commit did not reach its write");

        assert_eq!(peer.commit(&early, instance).await, Ok(Commit::Accepted));
        let mut read = pin!(settled(&mut reader, None, NonZeroUsize::MAX));
        assert!(
            timeout(WAIT, &mut read).await.is_err(),
            "the reader passed the commit in flight"
        );
        assert_eq!(
            timeout(10 * WAIT, peer.commit(&next, instance)).await,
            Ok(Ok(Commit::Accepted))
        );
        open.rollback().await.expect("the end of the open write");
        assert_eq!(in_flight.await, Ok(Commit::Accepted));
        let log = read.await.expect("the audit log");
        let operations: Vec<_> = log.records.iter().map(|(key, _)| &key.as_bytes()[17..]).collect();
        assert_eq!(operations, [b"a", b"b"]);
    });
}

/// Contract: a start, a commit, and a journal entry that returned survive a crash of PostgreSQL, also when its settings
/// let a commit return before it is on the disk. After a lost removal, a removed passkey works again.
#[test]
fn each_write_that_returned_survives_a_crash_of_a_server_with_asynchronous_commits() {
    let asynchronous = ["-cfsync=off", "-csynchronous_commit=off", "-cwal_writer_delay=10s"];
    let mut cluster = Cluster::configured(19, ECDSA, &asynchronous);
    let address = cluster.address();
    sql(address, "postgres", async |client| {
        let created = client.execute("CREATE DATABASE journal", &[]).await;
        created.expect("the journal database");
    });
    let mut crash = || {
        cluster.stop("-QUIT");
        cluster.launch();
    };
    let store = async || connect(address, "postgres", "store").await.expect("the store");
    let registration = durability::key(Kind::Registration, b"a");
    let (proposal, _) = durability::enrollment(b"a", registration.clone(), Some(b"a"));
    let floor = Body::Floor(Floor {
        kind: Kind::Session,
        value: 1,
    });
    let limits = rsauthnz::limits::Limits::default();
    let append = Mark::EMPTY.next(&proposal.operation().id, &floor, limits);
    let append = append.expect("a journal entry");

    let instance = run(async { store().await.start(Instance(0)).await }).expect("a start");
    crash();
    run(async {
        let mut store = store().await;
        assert_eq!(store.instance().await, Ok(instance));
        assert_eq!(store.commit(&proposal, instance).await, Ok(Commit::Accepted));
    });
    crash();
    run(async {
        let mut store = store().await;
        let found = Store::read(&mut store, &registration).await.expect("a read");
        assert!(found.is_some(), "the commit is lost");
        assert_eq!(store.append(&append, instance).await, Ok(JournalWrite::Accepted));
    });
    crash();
    let entries = run(async { Journal::read(&mut store().await, Sequence(0), NonZeroUsize::MIN).await });
    assert_eq!(entries.expect("the journal").len(), 1, "the entry is lost");
}

/// Contract: an expiry pass reads no live record. A request runs the pass, so its time must not grow with the store.
#[test]
fn an_expiry_pass_reads_no_live_record() {
    with_bindings(19, async |make| {
        let address = make().control.address;
        let connections = pool(address, "postgres");
        let journal = pool(address, "journal");
        let mut store = Postgres::new(Arc::clone(&connections), journal, settings("live".into(), address));
        let live = |session: u32| {
            let record = Record {
                version: durability::version(),
                end: Some(Duration::from_secs(2_000_000_000)),
                data: [].into(),
            };
            (durability::key(Kind::Session, &session.to_be_bytes()), record)
        };
        let live: Vec<_> = (0..1_000).map(live).collect();
        assert_eq!(store.install(&live).await, Ok(Installed::Accepted));
        // The store used one connection, so the pool gives that one, with its counts.
        let rows_read = async || {
            let mut connection = connections.get().await.expect("the connection of the store");
            let flushed = connection.execute("SELECT pg_stat_force_next_flush()", &[]).await;
            flushed.expect("the counts of the connection");
            let sql = "SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_user_tables WHERE relname = 'rsauthnz_record'";
            let rows = connection.query(sql, &[]).await.expect("the counts of the table");
            rows.get(0).expect("the table").get::<i64>(0).expect("a count")
        };
        let before = rows_read().await;
        let (now, limit) = (Duration::from_secs(1_900_000_000), NonZeroUsize::MIN);
        assert_eq!(store.candidates(Kind::Session, now, limit).await, Ok(Vec::new()));
        assert_eq!(rows_read().await, before);
    });
}

#[test]
fn postgresql_19_moves_an_authority_export_to_and_from_the_memory_binding() {
    moves(19);
}

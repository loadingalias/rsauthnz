//! The official PostgreSQL binding of rsauthnz: each primitive of the storage contract ([`Store`], [`Journal`], and
//! [`Import`]) on PostgreSQL 15 and later, through the owned client `rspostgres`. No C enters its closure.
//!
//! - **Two databases.** The records live in the store database. The restore journal and the store instance number live
//!   in the journal database, outside the failure domain of the snapshots of the store database.
//! - **Many stores.** Each store has a name ([`Settings::store`]). The stores share one set of tables, with the name
//!   first in each primary key, so a new store adds rows and no relations. A handle owns no connection: each store of
//!   a server takes its connections from one [`Pool`] for each database.
//! - **Commit.** Each commit is one transaction at READ COMMITTED. It first locks each key that it reads or writes,
//!   absent keys included, with advisory locks in one sorted statement, so two steps never deadlock. Then one query
//!   reads each key, and one statement writes each change. Two steps of disjoint keys never conflict. SERIALIZABLE
//!   would abort one of two such steps when their keys share an index page, which the contract forbids.
//! - **Audit log.** A commit reads the last key of the log with its other keys, so its position costs no round trip.
//!   [`Store::settle`] waits for the commits in flight, and only for a new record. No commit waits for it.
//! - **Durability.** A commit that returned is on the disk of PostgreSQL, also when the database or the role sets
//!   `synchronous_commit` to `off`. Each write raises it to `local`, and keeps each stricter setting.
//! - **Expiry.** An index of the ends of each kind gives the ended records, so a pass reads no live record.
//! - **Clock.** A commit with a deadline reads `clock_timestamp()` of the store database in its transaction, after its
//!   dependencies ([`Clock::Step`]), with the bound that the operator states ([`Settings::clock_bound`]).
//!
//! With the feature `tokio`, [`Postgres::connect`](Postgres) makes the two pools and the tables, and gives the store of
//! an `Auth`:
//!
//! ```no_run
//! # #[cfg(feature = "tokio")]
//! # mod example {
//! use core::time::Duration;
//!
//! use rsauthnz::store::{Capacity, Retention};
//! use rsauthnz_postgres::{Database, Error, Password, Postgres, Settings};
//!
//! async fn connect(store: Password, journal: Password) -> Result<impl rsauthnz::store::Store, Error> {
//!     let database = |host: &str, name: &str, password| Database {
//!         host: host.into(),
//!         port: 5432,
//!         database: name.into(),
//!         user: "auth".into(),
//!         password,
//!     };
//!     let store = database("db.example.com", "auth", store);
//!     let journal = database("journal.example.com", "auth_journal", journal);
//!     let settings = Settings {
//!         store: "example".into(),
//!         // The `maxerror` of chrony on the database host, with a margin.
//!         clock_bound: Duration::from_millis(50),
//!         journal: "journal.example.com/auth_journal".into(),
//!         failure_domain: "another cluster with its own backups".into(),
//!         // A year of audit, and a day to resolve a lost response.
//!         retention: Retention {
//!             audit: Duration::from_secs(365 * 86_400),
//!             outcome: Duration::from_secs(86_400),
//!         },
//!         signatures: Capacity::default(),
//!     };
//!     // `None` trusts the anchors of the operating system.
//!     Postgres::connect(store, journal, None, settings).await
//! }
//! # }
//! ```

use core::fmt;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::HashMap;
use std::sync::Arc;
#[cfg(feature = "tokio")]
use std::sync::Mutex;

use rsauthnz::cbor;
use rsauthnz::id::AuthorityVersion;
use rsauthnz::limits::Limits;
use rsauthnz::store::journal::{Append, Link, Mark};
use rsauthnz::store::{
    self, Capacity, Clock, Commit, CrashInjection, CrashLoss, Declaration, Entry, Expiry, Import, Insert, Inserted,
    Installed, Instance, Isolation, Journal, JournalWrite, Kind, Raise, Reclaim, Record, Restore, Retention, Sequence,
    Store,
};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::{Change, Dependency, Key, Proposal};
use rscrypto::SipRandomState;
use rsnetwork::bind::Transport;
use rsnetwork::tls;
#[cfg(feature = "tokio")]
use rspostgres::{ChannelBinding, Entry as Start, Tls};
use rspostgres::{Client, Connect, Param, Pool, Row, Rows, Transaction, Type};
#[cfg(feature = "tokio")]
pub use rspostgres::{Password, tokio::Connector};

/// The relations of the store database, each with the statement of [`migrate`] that makes it.
const STORE_SCHEMA: [(&str, &str); 4] = [
    // The record with the empty key holds the store instance number. No key of the core is empty.
    (
        "rsauthnz_record",
        "CREATE TABLE IF NOT EXISTS rsauthnz_record (store text NOT NULL, key bytea NOT NULL, version bytea NOT NULL, \
         \"end\" bytea, data bytea NOT NULL, shard int8, share bytea, PRIMARY KEY (store, key))",
    ),
    (
        "rsauthnz_record_shard",
        "CREATE INDEX IF NOT EXISTS rsauthnz_record_shard ON rsauthnz_record (store, shard, \"end\") \
         WHERE shard IS NOT NULL",
    ),
    (
        "rsauthnz_record_share",
        "CREATE INDEX IF NOT EXISTS rsauthnz_record_share ON rsauthnz_record (store, share, \"end\") \
         WHERE share IS NOT NULL",
    ),
    // The audit log is not in it: it is the largest kind, and a pass reads its start with a range.
    (
        "rsauthnz_record_end",
        "CREATE INDEX IF NOT EXISTS rsauthnz_record_end ON rsauthnz_record (store, substr(key, 1, 1), \"end\") \
         WHERE \"end\" IS NOT NULL AND substr(key, 1, 1) <> '\\x2d'",
    ),
];

/// The relations of the journal database, each with the statement of [`migrate`] that makes it.
const JOURNAL_SCHEMA: [(&str, &str); 2] = [
    (
        "rsauthnz_journal_head",
        "CREATE TABLE IF NOT EXISTS rsauthnz_journal_head (store text PRIMARY KEY, instance int8 NOT NULL, \
         sequence int8 NOT NULL, link bytea NOT NULL)",
    ),
    (
        "rsauthnz_journal",
        "CREATE TABLE IF NOT EXISTS rsauthnz_journal (store text NOT NULL, sequence int8 NOT NULL, \
         data bytea NOT NULL, PRIMARY KEY (store, sequence))",
    ),
];

/// The most bytes of one record: one row stays under the 1 MiB message bound of the client.
pub const RECORD_BYTES_MAX: usize = 1_000_000;

/// The most records of one commit: each record takes 6 parameters, under the 65,535 of one statement.
pub const COMMIT_ITEMS_MAX: usize = 4_096;

/// The most bytes of one commit: the most bytes of one message to PostgreSQL.
pub const COMMIT_BYTES_MAX: usize = 1 << 30;

/// The most keys of one statement of an import.
const BATCH: usize = 1_000;

/// The key of the store instance number, in the list of the keys of a statement.
const INSTANCE: &str = "''::bytea";

/// The item of a `FROM` that makes the transaction of a write durable ([`CrashLoss::Unsynced`]).
const DURABLE: &str = "set_config('synchronous_commit', \
                       replace(current_setting('synchronous_commit'), 'off', 'local'), true) AS durable";

/// The last key of the audit log of the store `$1`: the last one that starts with the number of [`Kind::Audit`].
const LAST_AUDIT: &str = "SELECT key FROM rsauthnz_record WHERE store = $1 AND key >= '\\x2d'::bytea AND \
                          key < '\\x2e'::bytea ORDER BY key DESC LIMIT 1";
const _: () = assert!(Kind::Audit as u8 == 0x2d);

/// The settings of the binding of one store.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The name of the store, which each of its rows holds. A server of many tenants gives each tenant its own store.
    pub store: String,
    /// The bound of the clock of the store database: the most that `clock_timestamp()` can differ from the true time,
    /// such as the `maxerror` of chrony with a margin. A bound below the true error breaks each deadline.
    pub clock_bound: Duration,
    /// Where the journal database is, such as its host and its name.
    pub journal: String,
    /// Why the journal database is outside the failure domain of the snapshots of the store database.
    pub failure_domain: String,
    /// How long the store keeps the audit record and the outcome record of each commit.
    pub retention: Retention,
    /// The capacity of the replay records of HTTP message signatures.
    pub signatures: Capacity,
}

/// The failure of a primitive. A handle that fails stops serving until [`Store::start`] or [`Store::instance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A call of the store database failed, or its outcome is unknown.
    Store(rspostgres::Error),
    /// A call of the journal database failed, or its outcome is unknown.
    Journal(rspostgres::Error),
    /// A row holds no valid form.
    Form,
    /// The handle failed before, and serves again only after a start.
    Stopped,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(f, "the store database: {error}"),
            Self::Journal(error) => write!(f, "the journal database: {error}"),
            Self::Form => f.write_str("a row of the store holds no valid form"),
            Self::Stopped => f.write_str("the handle failed and serves again only after a start"),
        }
    }
}

impl core::error::Error for Error {}

/// The error of a call of the store database. `of_journal` makes it one of the journal database.
impl From<rspostgres::Error> for Error {
    fn from(error: rspostgres::Error) -> Self {
        Self::Store(error)
    }
}

impl Error {
    fn of_journal(self) -> Self {
        match self {
            Self::Store(error) => Self::Journal(error),
            error => error,
        }
    }
}

/// Makes the tables and the indexes of the store database of `store` and the journal database of `journal`. When a
/// database has them all, it changes nothing, and the role needs no right to make a table.
///
/// # Errors
///
/// [`Error::Store`] or [`Error::Journal`] if a statement fails.
pub async fn migrate<C: Connect>(store: &Arc<Pool<C>>, journal: &Arc<Pool<C>>) -> Result<(), Error> {
    make(store, &STORE_SCHEMA).await?;
    make(journal, &JOURNAL_SCHEMA).await.map_err(Error::of_journal)
}

/// Makes the relations of `schema` in the database of `pool`, unless it has them all.
async fn make<C: Connect>(pool: &Arc<Pool<C>>, schema: &[(&str, &str)]) -> Result<(), Error> {
    let exist = schema
        .iter()
        .map(|(name, _)| format!("to_regclass('{name}') IS NOT NULL"));
    let exist = format!("SELECT {}", exist.collect::<Vec<_>>().join(" AND "));
    let mut connection = pool.get().await?;
    if connection.query(&exist, &[]).await?.get(0).ok_or(Error::Form)?.get(0)? {
        return Ok(());
    }
    // `IF NOT EXISTS` fails when another transaction makes the relation at the same time, so the servers of a first start
    // wait here for each other.
    let mut t = connection.transaction(rspostgres::Isolation::ReadCommitted).await?;
    t.execute("SELECT pg_advisory_xact_lock(hashtext('rsauthnz.schema'))", &[])
        .await?;
    for (_, sql) in schema {
        t.execute(sql, &[]).await?;
    }
    Ok(t.commit().await?)
}

/// One database of a store ([`Postgres::connect`]): its server, and the role that signs in.
#[cfg(feature = "tokio")]
#[derive(Debug)]
pub struct Database {
    /// The DNS name or the IP address of the server, which its certificate must hold. Each connection resolves a name
    /// again, so it follows a failover.
    pub host: String,
    /// The port of the server, such as 5432.
    pub port: u16,
    /// The name of the database.
    pub database: String,
    /// The role.
    pub user: String,
    /// The password of the role.
    pub password: Password,
}

/// The most connections of each pool of [`Postgres::connect`]. A driver of an `Auth` uses one of them, so more drivers
/// ([`Builder::drivers`](rsauthnz::auth::Builder::drivers)) commit no more at one time.
#[cfg(feature = "tokio")]
pub const CONNECTIONS_MAX: NonZeroUsize = NonZeroUsize::new(16).expect("not zero");

#[cfg(feature = "tokio")]
impl Postgres<Connector> {
    /// Connects to the databases `store` and `journal`, makes their tables ([`migrate`]), and gives the handle of the
    /// store of `settings`. Each connection has TLS that trusts only `roots`, the PEM text of certificates, or the anchors
    /// of the operating system for `None`, and SCRAM-SHA-256 that binds to it. Each database has a pool of at most
    /// [`CONNECTIONS_MAX`] connections. [`Self::new`] takes pools with other settings.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] or [`Error::Journal`] for a failed connection or statement, and [`Error::Store`] for refused
    /// `roots`.
    pub async fn connect(
        store: Database,
        journal: Database,
        roots: Option<&[u8]>,
        settings: Settings,
    ) -> Result<Self, Error> {
        let tls = Tls::trusting(roots)?;
        let [store, journal] = [store, journal].map(|database| {
            let connector = Connector {
                server: database.host.clone(),
                host: database.host,
                port: database.port,
                tls: tls.clone(),
                user: database.user,
                database: database.database,
                password: database.password,
                entry: Start::Request,
                channel_binding: ChannelBinding::Required,
                limits: rspostgres::Limits::default(),
                random: Mutex::new(rsauthnz::random::system()),
            };
            Pool::new(connector, CONNECTIONS_MAX)
        });
        migrate(&store, &journal).await?;
        Ok(Self::new(store, journal, settings))
    }
}

/// A handle of the binding of one store. Its clones are handles of the same store: give each concurrent caller,
/// such as each driver of a server, its own clone.
pub struct Postgres<C: Connect> {
    store: Arc<Pool<C>>,
    journal: Arc<Pool<C>>,
    settings: Arc<Settings>,
    hasher: SipRandomState,
    clock: Option<Arc<dyn Fn() -> Reading + Send + Sync>>,
    stopped: bool,
}

impl<C: Connect> Clone for Postgres<C> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            journal: Arc::clone(&self.journal),
            settings: Arc::clone(&self.settings),
            hasher: self.hasher.clone(),
            clock: self.clock.clone(),
            stopped: self.stopped,
        }
    }
}

impl<C: Connect> fmt::Debug for Postgres<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Postgres")
            .field("store", &self.settings.store)
            .field("stopped", &self.stopped)
            .finish_non_exhaustive()
    }
}

/// A connection or a transaction, which runs one statement.
trait Query {
    async fn rows(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Rows, rspostgres::Error>;
}

impl<B: Transport<Connection = tls::Stream>> Query for Client<B> {
    async fn rows(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Rows, rspostgres::Error> {
        self.query(sql, params).await
    }
}

impl<B: Transport<Connection = tls::Stream>> Query for Transaction<'_, B> {
    async fn rows(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Rows, rspostgres::Error> {
        self.query(sql, params).await
    }
}

/// The parameters of one written record that the binding makes: its version, its end, and its shard.
type Form = (Vec<u8>, Option<[u8; 12]>, Option<i64>);

/// The records of one read, by key.
type Records = HashMap<Box<[u8]>, Record, SipRandomState>;

/// The placeholders `$first` to `$first + count - 1`, separated by commas.
fn list(first: usize, count: usize) -> String {
    (first..first + count)
        .map(|at| format!("${at}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The form of a time, which sorts as the time: the seconds and the nanoseconds, each big-endian.
fn time(time: Duration) -> [u8; 12] {
    let mut form = [0; 12];
    form[..8].copy_from_slice(&time.as_secs().to_be_bytes());
    form[8..].copy_from_slice(&time.subsec_nanos().to_be_bytes());
    form
}

fn read_time(form: &[u8]) -> Result<Duration, Error> {
    let (seconds, nanos) = form.split_first_chunk::<8>().ok_or(Error::Form)?;
    let nanos = u32::from_be_bytes(nanos.try_into().map_err(|_| Error::Form)?);
    (nanos < 1_000_000_000).ok_or(Error::Form)?;
    Ok(Duration::new(u64::from_be_bytes(*seconds), nanos))
}

fn version(version: &AuthorityVersion) -> Vec<u8> {
    cbor::encode(&version.to_cbor(), Limits::default()).expect("a version has no map and no simple value")
}

/// The record of a row `[key, version, end, data]`, or the store instance number for the empty key.
fn record(row: Row<'_>) -> Result<(Box<[u8]>, Option<Record>), Error> {
    let key: &[u8] = row.get(0)?;
    let data: &[u8] = row.get(3)?;
    if key.is_empty() {
        return Ok((key.into(), None));
    }
    let version = cbor::decode(row.get(1)?, Limits::default()).map_err(|_| Error::Form)?;
    let end: Option<&[u8]> = row.get(2)?;
    let record = Record {
        version: AuthorityVersion::from_cbor(&version).map_err(|_| Error::Form)?,
        end: end.map(read_time).transpose()?,
        data: data.into(),
    };
    Ok((key.into(), Some(record)))
}

/// The instance number of the data of the record with the empty key.
fn instance(data: &[u8]) -> Result<Instance, Error> {
    Ok(Instance(u64::from_be_bytes(data.try_into().map_err(|_| Error::Form)?)))
}

fn parsed(bytes: &[u8]) -> Result<Key, Error> {
    Key::new(bytes).map_err(|_| Error::Form)
}

fn int(value: u64) -> Result<i64, Error> {
    i64::try_from(value).map_err(|_| Error::Form)
}

/// The SQL form of a count limit, which saturates.
fn count(limit: NonZeroUsize) -> Param<'static> {
    Param::I64(i64::try_from(limit.get()).unwrap_or(i64::MAX))
}

/// Locks each key of `keys` in the transaction `t`, in one statement in a fixed order: the store instance number first
/// and shared, so a start waits for each step, then each key in the order of its hash, so two steps never deadlock.
/// Before them, a lock on a random number lets a settled mark wait for this step alone. PostgreSQL ends the transaction
/// of a client that sends no statement for 5 seconds, so a client that is gone holds no lock longer.
async fn lock(t: &mut impl Query, store: &str, keys: &[&[u8]]) -> Result<(), Error> {
    let mut params = vec![Param::Text(store), Param::Bytes(&[])];
    params.extend(keys.iter().map(|key| Param::Bytes(key)));
    let values: Vec<String> = (2..=params.len()).map(|at| format!("(${at}::bytea)")).collect();
    // PostgreSQL evaluates a volatile output expression after the sort.
    let sql = format!(
        "SELECT CASE WHEN k = ''::bytea THEN pg_advisory_xact_lock_shared(h) ELSE pg_advisory_xact_lock(h) END \
         FROM {DURABLE}, set_config('idle_in_transaction_session_timeout', '5s', true), \
         pg_advisory_xact_lock(hashtext($1), (random() * 2147483647)::int4), \
         (SELECT k, hashtextextended($1 || ':' || encode(k, 'hex'), 0) AS h FROM (VALUES {}) AS v (k)) AS l \
         ORDER BY k <> ''::bytea, h",
        values.join(", ")
    );
    t.rows(&sql, &params).await?;
    Ok(())
}

/// The keys of the lock of the count of the shard and of the share of the signature record `key`, which no key of
/// the core has: none for a key of another kind.
fn groups(capacity: &Capacity, key: &Key) -> Option<[Vec<u8>; 2]> {
    let (share, shard) = (store::share(key)?, capacity.shard(key)?);
    Some([
        [b"shard".as_slice(), &(shard as u64).to_be_bytes()].concat(),
        [b"share", share].concat(),
    ])
}

/// Whether `dependency` holds for the records of `found`.
fn holds(found: &Records, dependency: &Dependency) -> bool {
    let record = found.get(read_key(dependency).as_bytes());
    match dependency {
        Dependency::Policy(version) | Dependency::Version(_, version) => {
            record.is_some_and(|record| record.version == *version)
        }
        Dependency::Absent(_) => record.is_none(),
    }
}

/// The key that `change` writes or ends.
const fn changed(change: &Change) -> &Key {
    match change {
        Change::Write { key, .. } | Change::End(key) => key,
    }
}

/// A record that a step writes: its key, its version, its end, and its data.
type Write<'a> = (&'a Key, &'a AuthorityVersion, Option<Duration>, &'a [u8]);

/// The key that `dependency` reads.
fn read_key(dependency: &Dependency) -> Key {
    match dependency {
        Dependency::Policy(version) => store::policy_key(version.owner()),
        Dependency::Version(key, _) | Dependency::Absent(key) => key.clone(),
    }
}

impl<C: Connect> Postgres<C> {
    /// The handle of the store of `settings`, with the connections of `store` and `journal`.
    /// The handle and its clones share one secret SipHash key from [`rsauthnz::random::system`].
    #[must_use]
    pub fn new(store: Arc<Pool<C>>, journal: Arc<Pool<C>>, settings: Settings) -> Self {
        let Ok(hasher) = SipRandomState::try_new_with(|key| {
            rsauthnz::random::system().fill_bytes(key);
            Ok::<(), !>(())
        });
        Self {
            store,
            journal,
            settings: Arc::new(settings),
            hasher,
            clock: None,
            stopped: false,
        }
    }

    /// The handle of another store in the two databases of this one, such as the store of another tenant. Both share the
    /// pools.
    #[must_use]
    pub fn tenant(&self, settings: Settings) -> Self {
        Self::new(Arc::clone(&self.store), Arc::clone(&self.journal), settings)
    }

    /// Replaces the clock of the store database with `clock` in each atomic step, such as the controlled clock of a
    /// test.
    #[must_use]
    pub fn with_clock(self, clock: impl Fn() -> Reading + Send + Sync + 'static) -> Self {
        Self {
            clock: Some(Arc::new(clock)),
            ..self
        }
    }

    fn serving(&self) -> Result<(), Error> {
        (!self.stopped).ok_or(Error::Stopped)
    }

    /// `result`, and the stop of the handle after a failure.
    fn checked<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        self.stopped |= result.is_err();
        result
    }

    /// The clock of one step: the clock of the store database, or the clock of [`Self::with_clock`].
    async fn now(&self, q: &mut impl Query) -> Result<Reading, Error> {
        if let Some(clock) = &self.clock {
            return Ok(clock());
        }
        let rows = q
            .rows("SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::int8", &[])
            .await?;
        let micros: i64 = rows.get(0).ok_or(Error::Form)?.get(0)?;
        let micros = u64::try_from(micros).map_err(|_| Error::Form)?;
        let bound = Some(self.settings.clock_bound);
        Ok(Reading::new(
            Duration::from_micros(micros),
            bound,
            ReadingSource::SystemClock,
        ))
    }

    /// The rows at `keys` and at `more`, a list of further keys in SQL, and the store instance number if `more` holds
    /// [`INSTANCE`].
    async fn read_rows(
        &self,
        q: &mut impl Query,
        keys: &[&[u8]],
        more: &[&str],
    ) -> Result<(Option<Instance>, Records), Error> {
        let mut params = vec![Param::Text(&self.settings.store)];
        params.extend(keys.iter().map(|key| Param::Bytes(key)));
        let mut keys = list(2, keys.len());
        for key in more {
            keys.push_str(if keys.is_empty() { "" } else { ", " });
            keys.push_str(key);
        }
        let sql =
            format!("SELECT key, version, \"end\", data FROM rsauthnz_record WHERE store = $1 AND key IN ({keys})");
        let rows = q.rows(&sql, &params).await?;
        let mut found = (None, Records::with_capacity_and_hasher(rows.len(), self.hasher.clone()));
        for row in rows.iter() {
            match record(row)? {
                (_, Some(record)) => drop(found.1.insert(row.get::<&[u8]>(0)?.into(), record)),
                (_, None) => found.0 = Some(instance(row.get(3)?)?),
            }
        }
        Ok(found)
    }

    /// The ended records that a step removes so that the new records at `written` fit the capacity, as
    /// [`store::reclaim`] selects them: never a record at a key of `kept`, and never a live one. A record has ended
    /// when its end is before `before`. A key of another kind, and a key in `found`, need no room. `None` when one
    /// removal cannot make room.
    async fn reclaims(
        &self,
        q: &mut impl Query,
        written: &[&Key],
        found: &Records,
        kept: &[&Key],
        before: Option<Duration>,
    ) -> Result<Option<Vec<Key>>, Error> {
        let capacity = self.settings.signatures;
        let store = self.settings.store.as_str();
        let (mut added, mut removed): (Vec<&Key>, Vec<Key>) = (Vec::new(), Vec::new());
        for &key in written {
            let (Some(share), Some(shard)) = (store::share(key), capacity.shard(key)) else {
                continue;
            };
            if found.contains_key(key.as_bytes()) || added.contains(&key) {
                continue;
            }
            let group = int(shard as u64)?;
            let counts = q
                .rows(
                    "SELECT count(*) FILTER (WHERE shard = $2), count(*) FILTER (WHERE share = $3) FROM \
                     rsauthnz_record WHERE store = $1 AND (shard = $2 OR share = $3)",
                    &[Param::Text(store), Param::I64(group), Param::Bytes(share)],
                )
                .await?;
            let row = counts.get(0).ok_or(Error::Form)?;
            let count = |base: i64, same: &dyn Fn(&Key) -> bool| -> Result<usize, Error> {
                let base = usize::try_from(base).map_err(|_| Error::Form)?;
                let added = added.iter().filter(|other| same(other)).count();
                let removed = removed.iter().filter(|other| same(other)).count();
                Ok(base.saturating_add(added).saturating_sub(removed))
            };
            let records = count(row.get(0)?, &|other| capacity.shard(other) == Some(shard))?;
            let held = count(row.get(1)?, &|other| store::share(other) == Some(share))?;
            if let Some(at) = store::reclaim(&capacity, records, held) {
                let Some(before) = before else {
                    return Ok(None);
                };
                let (column, group) = match at {
                    Reclaim::Share => ("share", Param::Bytes(share)),
                    Reclaim::Shard => ("shard", Param::I64(group)),
                };
                let sql = format!(
                    "SELECT key FROM rsauthnz_record WHERE store = $1 AND {column} = $2 AND \"end\" < $3 \
                     ORDER BY \"end\", key LIMIT $4"
                );
                let before = time(before);
                let limit = int((removed.len() + kept.len() + 1) as u64)?;
                let rows = q
                    .rows(
                        &sql,
                        &[Param::Text(store), group, Param::Bytes(&before), Param::I64(limit)],
                    )
                    .await?;
                let mut ended = None;
                for row in rows.iter() {
                    let other = parsed(row.get(0)?)?;
                    if !removed.contains(&other) && !kept.contains(&&other) {
                        ended = Some(other);
                        break;
                    }
                }
                let Some(ended) = ended else {
                    return Ok(None);
                };
                let same_share = store::share(&ended) == Some(share);
                if !capacity.admits(records.strict_sub(1), held.strict_sub(usize::from(same_share))) {
                    return Ok(None);
                }
                removed.push(ended);
            }
            added.push(key);
        }
        Ok(Some(removed))
    }

    /// Deletes the records of `removed` and writes the records of `written` in one statement.
    async fn write(&self, q: &mut impl Query, removed: &[&[u8]], written: &[Write<'_>]) -> Result<(), Error> {
        let capacity = self.settings.signatures;
        let forms: Vec<Form> = written
            .iter()
            .map(|(key, version_of, end, _)| {
                let shard = capacity.shard(key).filter(|_| store::share(key).is_some());
                Ok((
                    version(version_of),
                    end.map(time),
                    shard.map(|shard| int(shard as u64)).transpose()?,
                ))
            })
            .collect::<Result<_, Error>>()?;
        let mut params = vec![Param::Text(&self.settings.store)];
        params.extend(removed.iter().map(|key| Param::Bytes(key)));
        let mut sql = String::new();
        if !removed.is_empty() {
            sql = format!(
                "WITH removed AS (DELETE FROM rsauthnz_record WHERE store = $1 AND key IN ({})) ",
                list(2, removed.len())
            );
        }
        let mut rows = Vec::with_capacity(written.len());
        for ((key, _, _, data), (version, end, shard)) in written.iter().zip(&forms) {
            rows.push(format!("($1, {})", list(params.len() + 1, 6)));
            params.extend([
                Param::Bytes(key.as_bytes()),
                Param::Bytes(version),
                end.as_ref().map_or(Param::Null(Type::BYTEA), |end| Param::Bytes(end)),
                Param::Bytes(data),
                shard.map_or(Param::Null(Type::INT8), Param::I64),
                store::share(key).map_or(Param::Null(Type::BYTEA), Param::Bytes),
            ]);
        }
        sql.push_str(&format!(
            "INSERT INTO rsauthnz_record VALUES {} ON CONFLICT (store, key) DO UPDATE SET version = excluded.version, \
             \"end\" = excluded.\"end\", data = excluded.data, shard = excluded.shard, share = excluded.share",
            rows.join(", ")
        ));
        q.rows(&sql, &params).await?;
        Ok(())
    }

    /// The atomic step of [`Store::commit`], in the transaction `t`, with the intent and outcome records of the
    /// proposal, and its audit record. The step holds its locks at the read of the last key of the audit log.
    async fn commit_step(
        &self,
        t: &mut impl Query,
        proposal: &Proposal,
        at: Instance,
        records: &[(Key, Record)],
        audit: &Record,
    ) -> Result<Commit, Error> {
        let (outcome, _) = store::outcome_record(proposal);
        let changes = proposal.changes();
        let signatures: Vec<&Key> = changes
            .iter()
            .filter_map(|change| match change {
                Change::Write { key, .. } if store::share(key).is_some() => Some(key),
                _ => None,
            })
            .collect();
        let dependencies: Vec<Key> = proposal.dependencies().iter().map(read_key).collect();
        let keys: Vec<&[u8]> = dependencies
            .iter()
            .chain([&outcome])
            .chain(signatures.iter().copied())
            .map(Key::as_bytes)
            .collect();
        let last = format!("({LAST_AUDIT})");
        let (current, found) = self.read_rows(t, &keys, &[INSTANCE, &last]).await?;
        if current != Some(at) {
            return Ok(Commit::Superseded);
        }
        let id = &proposal.operation().id;
        if let Some(operation) = found
            .get(outcome.as_bytes())
            .and_then(|record| store::outcome_of(id, record))
        {
            return Ok(Commit::Recorded(operation));
        }
        if !proposal
            .dependencies()
            .iter()
            .all(|dependency| holds(&found, dependency))
        {
            return Ok(Commit::Conflict);
        }
        let mut before = None;
        if proposal.deadline().is_some() || !signatures.is_empty() {
            let now = self.now(t).await?;
            if store::expired(proposal.deadline(), now) {
                return Ok(Commit::Expired);
            }
            before = now.earliest().ok();
        }
        let kept: Vec<&Key> = changes.iter().map(changed).collect();
        let Some(reclaimed) = self.reclaims(t, &signatures, &found, &kept, before).await? else {
            return Ok(Commit::Full);
        };
        let mut removed: Vec<&[u8]> = reclaimed.iter().map(Key::as_bytes).collect();
        let audits = found.keys().filter(|key| key.first() == Some(&(Kind::Audit as u8)));
        let last = audits.max().map(|key| parsed(key)).transpose()?;
        let position = store::audit_key(last.as_ref(), at, id);
        let mut written: Vec<Write<'_>> = records
            .iter()
            .map(|(key, record)| (key, record))
            .chain([(&position, audit)])
            .map(|(key, record)| (key, &record.version, record.end, &*record.data))
            .collect();
        for change in changes {
            match change {
                Change::Write {
                    key,
                    version,
                    end,
                    data,
                } => written.push((key, version, *end, data)),
                Change::End(key) => removed.push(key.as_bytes()),
            }
        }
        self.write(t, &removed, &written).await?;
        Ok(Commit::Accepted)
    }

    /// The atomic step of [`Store::insert_replay`], in the transaction `t`.
    async fn insert_step(&self, t: &mut impl Query, insert: &Insert) -> Result<Inserted, Error> {
        let floor = store::floor_key();
        let keys = [floor.as_bytes(), insert.key().as_bytes()];
        let (current, found) = self.read_rows(t, &keys, &[INSTANCE]).await?;
        if !insert.admits(found.get(floor.as_bytes()), current.unwrap_or(Instance(0))) {
            return Ok(Inserted::Floor);
        }
        if found.contains_key(insert.key().as_bytes()) {
            return Ok(Inserted::Present);
        }
        let now = self.now(t).await?;
        let Some(reclaimed) = self
            .reclaims(t, &[insert.key()], &found, &[], now.earliest().ok())
            .await?
        else {
            return Ok(Inserted::Full);
        };
        if store::expired(Some(insert.deadline()), now) {
            return Ok(Inserted::Expired);
        }
        let (removed, record): (Vec<&[u8]>, Record) = (reclaimed.iter().map(Key::as_bytes).collect(), insert.record());
        self.write(
            t,
            &removed,
            &[(insert.key(), &record.version, record.end, &record.data)],
        )
        .await?;
        Ok(Inserted::Accepted)
    }

    /// The atomic step of [`Store::remove`], in the transaction `t`.
    async fn remove_step(
        &self,
        t: &mut impl Query,
        keys: &[Key],
        before: Duration,
        at: Instance,
    ) -> Result<Expiry, Error> {
        let keys: Vec<&[u8]> = keys.iter().map(Key::as_bytes).collect();
        let (current, found) = self.read_rows(t, &keys, &[INSTANCE]).await?;
        if current != Some(at) {
            return Ok(Expiry::Superseded);
        }
        let ended: Vec<&[u8]> = keys
            .into_iter()
            .filter(|key| {
                found
                    .get(*key)
                    .is_some_and(|record| record.end.is_some_and(|end| end < before))
            })
            .collect();
        if !ended.is_empty() {
            let mut params = vec![Param::Text(&self.settings.store)];
            params.extend(ended.iter().map(|key| Param::Bytes(key)));
            let sql = format!(
                "DELETE FROM rsauthnz_record WHERE store = $1 AND key IN ({})",
                list(2, ended.len())
            );
            t.rows(&sql, &params).await?;
        }
        Ok(Expiry::Removed(ended.len()))
    }

    /// The store instance number at the journal, or 0 before the first start.
    async fn journal_instance(&self) -> Result<Instance, Error> {
        let sql = "SELECT instance FROM rsauthnz_journal_head WHERE store = $1";
        let number = self.instance_of(sql, &[Param::Text(&self.settings.store)]).await;
        Ok(number.map_err(Error::of_journal)?.unwrap_or(Instance(0)))
    }

    /// Installs the next store instance number at the journal, above the installed one and `after`.
    async fn next_instance(&self, after: Instance) -> Result<Instance, Error> {
        let sql = format!(
            "INSERT INTO rsauthnz_journal_head SELECT $1, $2 + 1, 0, $3 FROM {DURABLE} ON CONFLICT (store) \
             DO UPDATE SET instance = greatest(rsauthnz_journal_head.instance, $2) + 1 RETURNING instance"
        );
        let store = Param::Text(&self.settings.store);
        let params = [store, Param::I64(int(after.0)?), Param::Bytes(&Mark::EMPTY.link.0)];
        let number = self.instance_of(&sql, &params).await;
        number.map_err(Error::of_journal)?.ok_or(Error::Form)
    }

    /// The store instance number that the statement `sql` of the journal database gives.
    async fn instance_of(&self, sql: &str, params: &[Param<'_>]) -> Result<Option<Instance>, Error> {
        let rows = self.journal.get().await?.query(sql, params).await?;
        let number = rows.get(0).map(|row| row.get::<i64>(0)).transpose()?;
        Ok(number.map(|number| Instance(number.cast_unsigned())))
    }
}

/// Runs `step` in a transaction of a connection of `pool` that first locks `keys` of `store` ([`lock`]), and commits
/// when `done` holds for its result.
async fn locked<C: Connect, T>(
    pool: &Arc<Pool<C>>,
    store: &str,
    keys: &[&[u8]],
    done: impl Fn(&T) -> bool,
    step: impl AsyncFnOnce(&mut Transaction<'_, C::Transport>) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut connection = pool.get().await?;
    let mut t = connection.transaction(rspostgres::Isolation::ReadCommitted).await?;
    lock(&mut t, store, keys).await?;
    let result = step(&mut t).await?;
    if done(&result) {
        t.commit().await?;
    } else {
        t.rollback().await?;
    }
    Ok(result)
}

impl<C: Connect> Store for Postgres<C> {
    type Error = Error;

    fn declaration(&self) -> Declaration {
        let settings = &self.settings;
        Declaration {
            isolation: Isolation::Serializable,
            crash_loss: CrashLoss::Unsynced,
            retention: settings.retention,
            crash_injection: CrashInjection::Unsupported,
            restore: Restore::Journal {
                location: settings.journal.as_str().into(),
                failure_domain: settings.failure_domain.as_str().into(),
            },
            key_bytes_max: Key::BYTES_MAX,
            clock: Clock::Step,
            signatures: settings.signatures,
            record_bytes_max: RECORD_BYTES_MAX,
            commit_items_max: COMMIT_ITEMS_MAX,
            commit_bytes_max: COMMIT_BYTES_MAX,
        }
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, Error> {
        let result = async {
            let next = self.next_instance(after).await?;
            // The copy in the store database, which each step compares. The exclusive lock waits for each step in flight
            // ([`lock`]). The copy never goes down.
            let mut connection = self.store.get().await?;
            connection
                .execute(
                    &format!(
                        "INSERT INTO rsauthnz_record (store, key, version, data) SELECT $1, ''::bytea, ''::bytea, $2 \
                         FROM {DURABLE}, pg_advisory_xact_lock(hashtextextended($1 || ':', 0)) ON CONFLICT (store, key) \
                         DO UPDATE SET data = excluded.data WHERE rsauthnz_record.data < excluded.data"
                    ),
                    &[Param::Text(&self.settings.store), Param::Bytes(&next.0.to_be_bytes())],
                )
                .await?;
            Ok(next)
        }
        .await;
        self.stopped = result.is_err();
        result
    }

    async fn instance(&mut self) -> Result<Instance, Error> {
        let result = self.journal_instance().await;
        self.stopped = result.is_err();
        result
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, Error> {
        let [record] = self.read_keys([key]).await?;
        Ok(record)
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], Error> {
        self.serving()?;
        let result = async {
            let mut connection = self.store.get().await?;
            let bytes = keys.map(Key::as_bytes);
            let (_, found) = self.read_rows(&mut *connection, &bytes, &[]).await?;
            // A repeated key gives the same record again.
            Ok(keys.map(|key| found.get(key.as_bytes()).cloned()))
        }
        .await;
        self.checked(result)
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, Error> {
        self.serving()?;
        let result = async {
            let mut records = store::intent_records(proposal).map_err(|_| Error::Form)?;
            let (audit, outcome) = store::retained(proposal, self.settings.retention);
            records.push(outcome);
            let changes = proposal.changes().iter().map(changed);
            let groups: Vec<[Vec<u8>; 2]> = changes
                .clone()
                .filter_map(|key| groups(&self.settings.signatures, key))
                .collect();
            let dependencies: Vec<Key> = proposal.dependencies().iter().map(read_key).collect();
            let keys: Vec<&[u8]> = dependencies
                .iter()
                .chain(changes)
                .chain(records.iter().map(|(key, _)| key))
                .map(Key::as_bytes)
                .chain(groups.iter().flatten().map(Vec::as_slice))
                .collect();
            let done = |commit: &Commit| matches!(commit, Commit::Accepted);
            let step = async |t: &mut Transaction<'_, C::Transport>| {
                self.commit_step(t, proposal, instance, &records, &audit).await
            };
            locked(&self.store, &self.settings.store, &keys, done, step).await
        }
        .await;
        self.checked(result)
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, Error> {
        self.serving()?;
        let (floor, groups) = (store::floor_key(), groups(&self.settings.signatures, insert.key()));
        let keys: Vec<&[u8]> = [floor.as_bytes(), insert.key().as_bytes()]
            .into_iter()
            .chain(groups.iter().flatten().map(Vec::as_slice))
            .collect();
        let done = |inserted: &Inserted| *inserted == Inserted::Accepted;
        let step = async |t: &mut Transaction<'_, C::Transport>| self.insert_step(t, insert).await;
        let result = locked(&self.store, &self.settings.store, &keys, done, step).await;
        self.checked(result)
    }

    /// Each step holds a lock of its own until its writes are visible, and reads the last key after it takes that lock.
    /// Thus each step that can have read an earlier key holds its lock after the first read here, and this waits for each
    /// of them. A later step takes another lock, so no step waits for a reader.
    async fn settle(&mut self, after: Option<&Key>) -> Result<Option<Key>, Error> {
        self.serving()?;
        let result = async {
            let store = [Param::Text(&self.settings.store)];
            let mut connection = self.store.get().await?;
            let rows = connection.query(LAST_AUDIT, &store).await?;
            let last = rows.get(0).map(|row| parsed(row.get(0)?)).transpose()?;
            if last.as_ref() > after {
                connection
                    .execute(
                        "SELECT pg_advisory_xact_lock_shared(hashtext($1), objid::int4) FROM pg_locks \
                         WHERE locktype = 'advisory' AND mode = 'ExclusiveLock' AND classid = hashtext($1)::oid AND \
                         objsubid = 2",
                        &store,
                    )
                    .await?;
            }
            Ok(last)
        }
        .await;
        self.checked(result)
    }

    async fn raise_clock(&mut self, _latest: Duration) -> Result<Raise, Error> {
        Ok(Raise::Done)
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, Error> {
        self.serving()?;
        let result = async {
            let mut connection = self.store.get().await?;
            // The order makes the index of the ends the cheapest plan, also with a small limit.
            let rows = connection
                .query(
                    "SELECT key FROM rsauthnz_record WHERE store = $1 AND substr(key, 1, 1) = $2 AND \"end\" < $3 \
                     ORDER BY \"end\" LIMIT $4",
                    &[
                        Param::Text(&self.settings.store),
                        Param::Bytes(&[kind as u8]),
                        Param::Bytes(&time(before)),
                        count(limit),
                    ],
                )
                .await?;
            rows.iter().map(|row| parsed(row.get(0)?)).collect()
        }
        .await;
        self.checked(result)
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, Error> {
        self.serving()?;
        let locks: Vec<&[u8]> = keys.iter().map(Key::as_bytes).collect();
        let done = |expiry: &Expiry| matches!(expiry, Expiry::Removed(_));
        let step = async |t: &mut Transaction<'_, C::Transport>| self.remove_step(t, keys, before, instance).await;
        let result = locked(&self.store, &self.settings.store, &locks, done, step).await;
        self.checked(result)
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, Error> {
        self.serving()?;
        let result = async {
            let mut connection = self.store.get().await?;
            // The first key after each key of the prefix, or none for a prefix of 0xff bytes.
            let mut high = prefix.as_bytes().to_vec();
            while high.pop_if(|last| *last == u8::MAX).is_some() {}
            if let Some(last) = high.last_mut() {
                *last += 1;
            }
            let low = match after {
                Some(after) if after >= prefix => (after.as_bytes(), ">"),
                _ => (prefix.as_bytes(), ">="),
            };

            let mut params = vec![Param::Text(&self.settings.store), Param::Bytes(low.0), count(limit)];
            let mut sql = format!(
                "SELECT key, version, \"end\", data FROM rsauthnz_record WHERE store = $1 AND key {} $2",
                low.1
            );
            if !high.is_empty() {
                params.push(Param::Bytes(&high));
                sql.push_str(" AND key < $4");
            }
            sql.push_str(" ORDER BY key LIMIT $3");
            let rows = connection.query(&sql, &params).await?;
            rows.iter()
                .map(|row| match record(row)? {
                    (bytes, Some(record)) => Ok((parsed(&bytes)?, record)),
                    (_, None) => Err(Error::Form),
                })
                .collect()
        }
        .await;
        self.checked(result)
    }
}

impl<C: Connect> Journal for Postgres<C> {
    type Error = Error;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, Error> {
        self.serving()?;
        let result = async {
            let (after, head, entry) = (append.after(), append.head(), append.entry());
            let mut connection = self.journal.get().await?;
            let appended = connection
                .execute(
                    &format!(
                        "WITH head AS (UPDATE rsauthnz_journal_head SET sequence = $3, link = $4 WHERE store = $1 AND \
                         instance = $2 AND sequence = $5 AND link = $6 RETURNING store) \
                         INSERT INTO rsauthnz_journal SELECT store, $3, $7 FROM head, {DURABLE}"
                    ),
                    &[
                        Param::Text(&self.settings.store),
                        Param::I64(int(instance.0)?),
                        Param::I64(int(head.sequence.0)?),
                        Param::Bytes(&head.link.0),
                        Param::I64(int(after.sequence.0)?),
                        Param::Bytes(&after.link.0),
                        Param::Bytes(&entry.data),
                    ],
                )
                .await?;
            Ok(if appended == 1 {
                JournalWrite::Accepted
            } else {
                JournalWrite::Conflict
            })
        }
        .await;
        self.checked(result.map_err(Error::of_journal))
    }

    /// Each append commits durably before it returns, so a sync only compares the instance.
    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, Error> {
        self.serving()?;
        let result = self.journal_instance().await.map(|current| {
            if current == instance {
                JournalWrite::Accepted
            } else {
                JournalWrite::Conflict
            }
        });
        self.checked(result)
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, Error> {
        self.serving()?;
        let result: Result<_, Error> = async {
            let mut connection = self.journal.get().await?;
            let rows = connection
                .query(
                    "SELECT sequence, data FROM rsauthnz_journal WHERE store = $1 AND sequence > $2 \
                     ORDER BY sequence LIMIT $3",
                    &[
                        Param::Text(&self.settings.store),
                        Param::I64(int(after.0)?),
                        count(limit),
                    ],
                )
                .await?;
            rows.iter()
                .map(|row| {
                    Ok(Entry {
                        sequence: Sequence(row.get::<i64>(0)?.cast_unsigned()),
                        data: row.get::<&[u8]>(1)?.into(),
                    })
                })
                .collect()
        }
        .await;
        self.checked(result.map_err(Error::of_journal))
    }
}

/// The writes of an import into a store that no start opened.
impl<C: Connect> Import for Postgres<C> {
    async fn install(&mut self, installed: &[(Key, Record)]) -> Result<Installed, Error> {
        if self.journal_instance().await? != Instance(0) {
            return Ok(Installed::Open);
        }
        let this = &*self;
        let keys: Vec<&[u8]> = installed.iter().map(|(key, _)| key.as_bytes()).collect();
        locked(
            &self.store,
            &self.settings.store,
            &keys,
            |installed| *installed == Installed::Accepted,
            async |t| {
                for batch in installed.chunks(BATCH) {
                    let keys: Vec<&[u8]> = batch.iter().map(|(key, _)| key.as_bytes()).collect();
                    if !this.read_rows(t, &keys, &[]).await?.1.is_empty() {
                        return Ok(Installed::Occupied);
                    }
                    let written: Vec<Write<'_>> = batch
                        .iter()
                        .map(|(key, record)| (key, &record.version, record.end, &*record.data))
                        .collect();
                    this.write(t, &[], &written).await?;
                }
                Ok(Installed::Accepted)
            },
        )
        .await
    }

    async fn install_journal(&mut self, after: Mark, entries: &[Entry]) -> Result<Installed, Error> {
        let store = self.settings.store.as_str();
        locked(
            &self.journal,
            store,
            &[],
            |installed| *installed == Installed::Accepted,
            async |t| {
                let head = t
                    .query(
                        "SELECT instance, sequence, link FROM rsauthnz_journal_head WHERE store = $1",
                        &[Param::Text(store)],
                    )
                    .await?;
                if let Some(row) = head.get(0) {
                    if row.get::<i64>(0)? != 0 {
                        return Ok(Installed::Open);
                    }
                    let link: &[u8] = row.get(2)?;
                    let head = Mark {
                        sequence: Sequence(row.get::<i64>(1)?.cast_unsigned()),
                        link: Link(link.try_into().map_err(|_| Error::Form)?),
                    };
                    let any = t
                        .query(
                            "SELECT 1 FROM rsauthnz_journal WHERE store = $1 LIMIT 1",
                            &[Param::Text(store)],
                        )
                        .await?;
                    if !any.is_empty() && head != after {
                        return Ok(Installed::Occupied);
                    }
                }
                let mut head = after;
                for entry in entries {
                    t.execute(
                        "INSERT INTO rsauthnz_journal VALUES ($1, $2, $3)",
                        &[
                            Param::Text(store),
                            Param::I64(int(entry.sequence.0)?),
                            Param::Bytes(&entry.data),
                        ],
                    )
                    .await?;
                    head = Mark::of(entry.sequence, &entry.data);
                }
                t.execute(
                    "INSERT INTO rsauthnz_journal_head VALUES ($1, 0, $2, $3) ON CONFLICT (store) DO UPDATE SET \
                     sequence = excluded.sequence, link = excluded.link",
                    &[
                        Param::Text(store),
                        Param::I64(int(head.sequence.0)?),
                        Param::Bytes(&head.link.0),
                    ],
                )
                .await?;
                Ok(Installed::Accepted)
            },
        )
        .await
        .map_err(Error::of_journal)
    }
}

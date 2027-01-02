//! The store of a site: a directory of its host, or two databases of PostgreSQL. The host file selects it.

use core::fmt;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::fs;
use std::path::PathBuf;

use rsauthnz::store::journal::{Append, Mark};
use rsauthnz::store::{
    Capacity, Commit, Declaration, Entry, Expiry, Import, Insert, Inserted, Installed, Instance, Journal, JournalWrite,
    Kind, Raise, Record, Retention, Sequence, Store,
};
use rsauthnz::time::Reading;
use rsauthnz::transition::{Key, Proposal};
use rsauthnz_postgres::{CONNECTIONS_MAX, Connector, Password, Postgres, Settings};

use crate::config::{self, Field, Object};
use crate::files::{self, Files};
use crate::host::{Failure, in_part, path};

/// The time in which a lost response can look up its outcome.
const OUTCOME: Duration = Duration::from_secs(24 * 60 * 60);

/// The commits at one time in a directory. They share the syncs of the store, so more of them cost no more time.
const DRIVERS: NonZeroUsize = NonZeroUsize::new(64).expect("not zero");

/// Where the store of a site and its journal are.
#[derive(Debug)]
pub(crate) enum Place {
    Directories(PathBuf, PathBuf),
    Databases(Box<Databases>),
}

/// The databases of the store and of the journal.
#[derive(Debug)]
pub(crate) struct Databases {
    store: Database,
    /// The largest error of the clock of the store database.
    clock_bound: Duration,
    journal: Database,
    /// The PEM file with the certificate authorities of both, or `None` for those of the operating system.
    roots: Option<PathBuf>,
}

/// A database. It has the path of the password and not the password, so no text of it shows one.
#[derive(Debug)]
struct Database {
    host: String,
    port: u16,
    database: String,
    user: String,
    password: PathBuf,
}

impl Place {
    /// Takes the fields of the store from a host file.
    pub(crate) fn read(file: &mut Object) -> Result<Self, config::Error> {
        let store = file.need("store")?;
        if store.as_text().is_some() {
            let store = path(store)?;
            let journal = file.take("journal").map(path).transpose()?;
            let journal = journal.unwrap_or_else(|| store.join("journal"));
            return Ok(Self::Directories(store, journal));
        }
        let mut store = store.object()?;
        let clock_bound = store.need("clockBound")?.duration()?;
        Ok(Self::Databases(Box::new(Databases {
            store: Database::read(store)?,
            clock_bound,
            journal: Database::read(file.need("journal")?.object()?)?,
            roots: file.take("databaseRoots").map(path).transpose()?,
        })))
    }

    /// The store of the site with the domain `domain`, and the commits at one time that it takes. A database can have the
    /// stores of many sites, each one with the name of its domain.
    pub(crate) async fn open(
        &self,
        domain: &str,
        audit: Duration,
        clock: impl Fn() -> Reading + Send + Sync + 'static,
    ) -> Result<(SiteStore, NonZeroUsize), Failure> {
        let (retention, signatures) = (
            Retention {
                audit,
                outcome: OUTCOME,
            },
            Capacity::default(),
        );
        let databases = match self {
            Self::Directories(store, journal) => {
                let files = Files::new(store.clone(), journal.clone(), retention, signatures, clock);
                return Ok((SiteStore::Directory(files), DRIVERS));
            }
            Self::Databases(databases) => databases,
        };
        let Databases {
            store,
            clock_bound,
            journal,
            roots,
        } = &**databases;
        let settings = Settings {
            store: domain.into(),
            clock_bound: *clock_bound,
            journal: format!("{}/{}", journal.host, journal.database),
            failure_domain: "the operator selects the database".into(),
            retention,
            signatures,
        };
        let roots = roots
            .as_ref()
            .map(|roots| fs::read(roots).map_err(in_part(&roots.to_string_lossy())));
        let roots = roots.transpose()?;
        let store = Postgres::connect(store.open()?, journal.open()?, roots.as_deref(), settings).await?;
        Ok((SiteStore::Databases(store), CONNECTIONS_MAX))
    }
}

impl Database {
    fn read(mut fields: Object) -> Result<Self, config::Error> {
        let database = Self {
            host: fields.need("host")?.text()?,
            port: fields.take("port").map_or(Ok(5432), Field::number)?,
            database: fields.need("database")?.text()?,
            user: fields.need("user")?.text()?,
            password: path(fields.need("passwordFile")?)?,
        };
        fields.done().map(|()| database)
    }

    /// The database with the password of its file, which can end with a line break.
    fn open(&self) -> Result<rsauthnz_postgres::Database, Failure> {
        let file = self.password.to_string_lossy();
        let mut password = fs::read_to_string(&self.password).map_err(in_part(&file))?;
        password.truncate(password.trim_end_matches(['\r', '\n']).len());
        Ok(rsauthnz_postgres::Database {
            host: self.host.clone(),
            port: self.port,
            database: self.database.clone(),
            user: self.user.clone(),
            password: Password::new(password).map_err(in_part(&file))?,
        })
    }
}

/// A store of either kind. One type serves both, so the program has each part of the library one time.
#[derive(Clone, Debug)]
pub(crate) enum SiteStore {
    Directory(Files),
    Databases(Postgres<Connector>),
}

/// The cause of a failed primitive.
#[derive(Debug)]
pub(crate) enum Error {
    Directory(files::Error),
    Databases(rsauthnz_postgres::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(error) => error.fmt(f),
            Self::Databases(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for Error {}

/// The answer of `$call` on the store `$store` of `$either`.
macro_rules! on {
    ($either:expr, $store:ident => $call:expr) => {
        match $either {
            SiteStore::Directory($store) => $call.await.map_err(Error::Directory),
            SiteStore::Databases($store) => $call.await.map_err(Error::Databases),
        }
    };
}

impl Store for SiteStore {
    type Error = Error;

    fn declaration(&self) -> Declaration {
        match self {
            Self::Directory(store) => store.declaration(),
            Self::Databases(store) => store.declaration(),
        }
    }

    async fn start(&mut self, after: Instance) -> Result<Instance, Error> {
        on!(self, store => store.start(after))
    }

    async fn instance(&mut self) -> Result<Instance, Error> {
        on!(self, store => store.instance())
    }

    async fn read(&mut self, key: &Key) -> Result<Option<Record>, Error> {
        on!(self, store => Store::read(store, key))
    }

    async fn read_keys<const N: usize>(&mut self, keys: [&Key; N]) -> Result<[Option<Record>; N], Error> {
        on!(self, store => store.read_keys(keys))
    }

    async fn insert_replay(&mut self, insert: &Insert) -> Result<Inserted, Error> {
        on!(self, store => store.insert_replay(insert))
    }

    async fn commit(&mut self, proposal: &Proposal, instance: Instance) -> Result<Commit, Error> {
        on!(self, store => store.commit(proposal, instance))
    }

    async fn settle(&mut self, after: Option<&Key>) -> Result<Option<Key>, Error> {
        on!(self, store => store.settle(after))
    }

    async fn raise_clock(&mut self, latest: Duration) -> Result<Raise, Error> {
        on!(self, store => store.raise_clock(latest))
    }

    async fn candidates(&mut self, kind: Kind, before: Duration, limit: NonZeroUsize) -> Result<Vec<Key>, Error> {
        on!(self, store => store.candidates(kind, before, limit))
    }

    async fn remove(&mut self, keys: &[Key], before: Duration, instance: Instance) -> Result<Expiry, Error> {
        on!(self, store => store.remove(keys, before, instance))
    }

    async fn range(
        &mut self,
        prefix: &Key,
        after: Option<&Key>,
        limit: NonZeroUsize,
    ) -> Result<Vec<(Key, Record)>, Error> {
        on!(self, store => store.range(prefix, after, limit))
    }
}

impl Journal for SiteStore {
    type Error = Error;

    async fn append(&mut self, append: &Append, instance: Instance) -> Result<JournalWrite, Error> {
        on!(self, store => store.append(append, instance))
    }

    async fn sync(&mut self, instance: Instance) -> Result<JournalWrite, Error> {
        on!(self, store => store.sync(instance))
    }

    async fn read(&mut self, after: Sequence, limit: NonZeroUsize) -> Result<Vec<Entry>, Error> {
        on!(self, store => Journal::read(store, after, limit))
    }
}

impl Import for SiteStore {
    async fn install(&mut self, records: &[(Key, Record)]) -> Result<Installed, Error> {
        on!(self, store => store.install(records))
    }

    async fn install_journal(&mut self, after: Mark, entries: &[Entry]) -> Result<Installed, Error> {
        on!(self, store => store.install_journal(after, entries))
    }
}

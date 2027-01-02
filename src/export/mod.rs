//! Authority export and import: the move of an authority to another deployment or storage binding, such as from a
//! managed service to its own hosts. No user enrolls again, no revocation comes back, and no one-use value works again.
//!
//! A move has four steps:
//!
//! 1. The cut-over closes the source store ([`Driver::cut_over`]). Each request and each start of a peer then refuses
//!    with [`driver::Error::Closed`], so no write lands after the export reads.
//! 2. The [`Exporter`] reads the closed store in bounded pages and gives the stream: a header, the records of each kind
//!    that the export holds ([`form`]), the restore journal after the low-water mark, each custody key and secret of
//!    the source, and a manifest that the key of the source authority signs. It gives the [`fingerprint`] of that key to
//!    the operator.
//! 3. The [`Importer`] reads the stream at the destination, and writes it into a store that no start opened
//!    ([`store::Import`]). It checks the key against the fingerprint of the operator, the relying-party ID, the
//!    signature, and the count and digest of each kind, of the journal, and of the keys. Then [`Custody::open`] keeps
//!    each sealed key of [`Checked::sealed`] in the custody of the destination, before its start.
//! 4. [`Driver::import`] activates the destination only with the [`Checked`] value of a whole stream. The activation is
//!    a restore: the counters continue above their floors, each pending ceremony ends, and a missing or gapped journal
//!    refuses. Each browser session stays, because the stream has each commit of the source.
//!
//! The store holds digests and public keys, never a secret. The keys and secrets stay in custody: [`Custody::seal`]
//! seals each one to the [`Recipient`](crate::custody::Recipient) of the destination custody, which the operator carries
//! to the source, and [`Exporter::sealed`] adds it to the stream. A key that cannot leave its custody, such as a key of a
//! Secure Enclave, stays behind ([`Exporter::stays`]), and the [`Report`] names it. An [`Auth`](crate::auth::Auth)
//! keeps its site secret at [`site_secret`](crate::auth::site_secret) and its first issuer key at
//! [`issuer_key`](crate::auth::issuer_key). A [`RelyingParty`] with no `Auth` needs its [`Keys`](crate::passkey::Keys)
//! at the destination too.
//!
//! The stream is a CBOR sequence ([RFC 8742](https://www.rfc-editor.org/rfc/rfc8742)) of bounded items. The first item
//! names the format, [`FORMAT`], and an import refuses another one.
//!
//! A move from one memory binding to another:
//!
//! ```
//! use core::pin::pin;
//! use core::task::{Context, Poll, Waker};
//! use core::time::Duration;
//!
//! use rsauthnz::crypto::Algorithm;
//! use rsauthnz::custody::{Handle, KeyId};
//! use rsauthnz::export::{self, Exporter, Importer};
//! use rsauthnz::id::Id;
//! use rsauthnz::limits::Limits;
//! use rsauthnz::passkey::{Keys, RelyingParty};
//! use rsauthnz::store::driver::{self, Driver, Status};
//! use rsauthnz::store::{Profile, Store as _};
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz_conformance::memory::{Memory, Schedule};
//! use rscrypto::auth::MlDsa65EcdsaP256;
//!
//! /// The output of a future of the memory binding, which is ready at its first poll.
//! fn ready<F: Future>(future: F) -> F::Output {
//!     match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
//!         Poll::Ready(output) => output,
//!         Poll::Pending => unreachable!("the memory binding does no I/O"),
//!     }
//! }
//!
//! let at = |seconds| Reading::new(Duration::from_secs(seconds), Some(Duration::from_secs(1)), ReadingSource::Caller);
//! let authority = Id::new("acme", "auth")?;
//! let keys = Keys { challenges: [3; 32], names: [4; 32] };
//! let rp = RelyingParty::new(authority.clone(), "app.example", "https://app.example", "Acme", keys, Limits::default())?;
//! // The key of the source authority. Custody holds it in production. Here rscrypto signs in place of custody.
//! let (public, secret) = MlDsa65EcdsaP256::generate_keypair(|out| {
//!     out.fill(7);
//!     Ok(())
//! })?;
//! let key = Handle::new(KeyId::from_bytes([7; 16]), Algorithm::MlDsa65EcdsaP256, &public.to_bytes())?;
//!
//! // The source: a store that a driver serves.
//! let mut source = Memory::new(Schedule::None);
//! let profile = Profile::new(source.declaration())?;
//! let mut driver = Driver::new(profile, Limits::default(), &mut rsauthnz::random::system())?;
//! driver.start(at(1_000));
//! ready(driver.run(&mut source))?;
//!
//! // 1. The cut-over closes the source.
//! driver.cut_over(at(1_010));
//! ready(driver.run(&mut source))?;
//! assert_eq!(driver.status(), Status::Refused(driver::Error::Closed));
//!
//! // 2. The export reads the closed store, and the key of the authority signs the manifest.
//! let mut exporter = Exporter::new(authority, &rp, &key, Limits::default())?;
//! let mut stream = Vec::new();
//! while let Some(effect) = exporter.effect() {
//!     let output = ready(driver::execute(&mut source, effect))?;
//!     stream.extend(exporter.give(output)?);
//! }
//! let unsigned = exporter.finish(at(1_010))?;
//! let signature = secret.sign_deterministic(unsigned.message(), &[])?;
//! let (last, report) = unsigned.sign(signature.as_bytes())?;
//! stream.extend(last);
//! // The operator gives this fingerprint to the import.
//! let fingerprint = export::fingerprint(&key);
//!
//! // 3. The import writes the stream into a store that no start opened.
//! let mut destination = Memory::new(Schedule::None);
//! let mut importer = Importer::new(rp.id(), fingerprint, Limits::default());
//! let mut rest = stream.as_slice();
//! loop {
//!     while let Some(effect) = importer.effect() {
//!         let installed = ready(export::install(&mut destination, effect))?;
//!         importer.give(installed)?;
//!     }
//!     match importer.read(rest)? {
//!         Some(read) => rest = &rest[read..],
//!         None => break,
//!     }
//! }
//! let checked = importer.finish(at(1_020))?;
//! assert_eq!(*checked.report(), report);
//!
//! // 4. The activation is a restore. Then the destination serves.
//! let profile = Profile::new(destination.declaration())?;
//! let mut driver = Driver::new(profile, Limits::default(), &mut rsauthnz::random::system())?;
//! driver.import(&checked, at(1_020))?;
//! ready(driver.run(&mut destination))?;
//! assert_eq!(driver.status(), Status::Serving);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```
//!
//! [`Driver::cut_over`]: driver::Driver::cut_over
//! [`Driver::import`]: driver::Driver::import
//! [`Custody::seal`]: crate::custody::Custody::seal
//! [`Custody::open`]: crate::custody::Custody::open

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::mem;
use core::num::NonZeroUsize;
use core::time::Duration;

use crate::cbor::{self, Value};
use crate::cose;
use crate::crypto::{Algorithm, Sha256, Verifier};
use crate::custody::{Handle, Item, KeyId, Sealed};
use crate::id::{Authority, AuthorityVersion, Id};
use crate::limits::{Limits, SignatureBudget};
use crate::passkey::RelyingParty;
use crate::store::driver::{self, Effect, Output, record};
use crate::store::journal::{self, History, Link, Mark};
use crate::store::{self, Entry, Installed, Instance, Kind, Record, Sequence, Store};
use crate::time::Reading;
use crate::transition::Key;

/// The first item of the header of a stream. Its number changes with the form of the stream.
// A new form of the stream or of the mark record needs a new seed `fuzz/seeds/export/stream`: the stream of the first
// test of `tests/passkey/export.rs`, then eight `0xff` bytes.
pub const FORMAT: &str = "rsauthnz.export.6";

/// The first item of the manifest, the bytes that the key of the source signs.
const MANIFEST: &str = "rsauthnz.export.manifest.6";

/// The first item of an item of a record.
const RECORD: &str = "record";

/// The first item of an item of a journal entry.
const ENTRY: &str = "entry";

/// The first item of an item of a custody key.
const KEY: &str = "key";

/// The first item of the last item: the manifest and its signature.
const SIGNED: &str = "signed";

/// The bytes that an item adds to the record or the entry that it holds: its key of at most [`Key::BYTES_MAX`] bytes,
/// its version, its end, and its heads. The header, with its origins and its public key, and the last item, with its
/// manifest and signature, are shorter than it too.
const ITEM_OVERHEAD: usize = 16_384;

/// The most data items of one item: the manifest, with three numbers for each kind, is the largest.
const ITEM_ITEMS: usize = 512;

/// The most records of one write of the importer.
const BATCH: NonZeroUsize = driver::PAGE;

/// The most bytes of the records of one write of the importer. A larger record is a write of its own.
const BATCH_BYTES: usize = 1 << 20;

/// What an export holds of the records of one kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Form {
    /// Each record, with its key, version, end, and form. The import writes it as the source held it.
    Record,
    /// No record. The destination does not have it, as a restore ends it: a ceremony or a one-use value in progress,
    /// whose value then refuses, or a replay record, whose replay floor the activation raises past the export.
    Ended,
}

/// The form of the records of `kind` in an export. Each new kind of the storage contract gets its form here, and its
/// round-trip case in the same change.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub const fn form(kind: Kind) -> Form {
    match kind {
        // Ceremonies and one-use values in progress: a restore ends each record that pays for no anchor, and an export
        // ends the ceremonies that pay for one too. The cut-over settled each consumption in doubt.
        Kind::Registration
        | Kind::SignIn
        | Kind::Login
        | Kind::CliEnrollment
        | Kind::AgentEnrollment
        | Kind::Approval
        | Kind::BridgeCode
        | Kind::BridgeRefresh
        // The agent signs a new request for a short secret at the destination.
        | Kind::AgentSecret
        // Replay records: the replay floor of the activation refuses each value from before the export.
        | Kind::Replay
        | Kind::Signature => Form::Ended,
        Kind::Credential
        | Kind::ProviderLink
        | Kind::Invitation
        | Kind::Session
        | Kind::Recovery
        | Kind::Bootstrap
        | Kind::Administrator
        | Kind::Agent
        | Kind::Grant
        | Kind::ReplayFloor
        | Kind::Audit
        | Kind::Outcome
        | Kind::Intent
        | Kind::Policy
        | Kind::Mark
        | Kind::Local
        | Kind::Issuer
        | Kind::Workload
        | Kind::Removal
        | Kind::AccountState
        | Kind::Turn
        | Kind::Ended
        | Kind::Name
        | Kind::Account
        | Kind::Site
        | Kind::Retired
        | Kind::BridgeToken
        | Kind::Budget
        | Kind::AccountLink
        // An open hold counts against its budget after a move, and the application settles it there.
        | Kind::Hold
        | Kind::OpenHold
        | Kind::ProviderTokens
        | Kind::ProviderSession
        | Kind::Tuple
        | Kind::Tile
        | Kind::Activity => Form::Record,
    }
}

/// The kinds whose records an export holds, in the order of their numbers.
fn held() -> impl Iterator<Item = Kind> {
    Kind::ALL.into_iter().filter(|kind| form(*kind) == Form::Record)
}

/// The fingerprint of the key that signs a manifest: its COSE Key Thumbprint, as [`Handle::fingerprint`] gives its text.
/// The operator takes it from the export and gives it to the import, which refuses a stream under another key.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn fingerprint(key: &Handle) -> [u8; 32] {
    key.thumbprint()
}

/// The cause of a refused export or import. No error holds a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The store is not closed. Run the cut-over first ([`driver::Driver::cut_over`]).
    Open,
    /// The mark record changed during the export: a reopen or a restore ran. Export again after a new cut-over.
    Changed,
    /// The key of the export is not a key of the default composite profile, or the key of the stream does not have the fingerprint
    /// of the import. Use the key of the source authority, and its fingerprint.
    Key,
    /// The signature of the manifest does not verify. Refuse the stream.
    Signature,
    /// The stream names another relying-party ID than the destination. No passkey works there, so refuse the stream.
    Site,
    /// A record of the store has more bytes than the limits admit. Export with larger limits.
    RecordBytes,
    /// The journal after the low-water mark has a gap, does not reach back to the mark, or has an entry that changed.
    /// Repair the journal of the source, or refuse the stream.
    Journal(journal::Error),
    /// The journal has more than [`driver::RESTORE_ENTRIES_MAX`] entries after the mark. Move the mark of the source
    /// first ([`driver::Driver::advance`]).
    Long,
    /// An item of the stream has no valid form, is out of order, or follows the manifest. Refuse the stream.
    Form,
    /// The manifest names other values than the header of the stream. Refuse the stream.
    Manifest,
    /// The count of the records of a kind, or of the journal entries, is not the count of the manifest. Refuse the
    /// stream.
    Count(Option<Kind>),
    /// The digest of the records of a kind, or of the journal entries, is not the digest of the manifest. Refuse the
    /// stream.
    Digest(Option<Kind>),
    /// The stream ended before its manifest, or a write waits. Read the rest of the stream.
    Incomplete,
    /// The reading of the destination is not after the reading of the export: its replay floor would be lower than the
    /// floor of the source. Import with a clock that has a bound and is after the export.
    Floor,
    /// The reading of the export has no known bound.
    Time,
    /// The destination holds another import, or a record of the stream. Import into a new store.
    Occupied,
    /// A start opened the destination. Import into a new store.
    Started,
    /// The binding gave an output that the export did not ask for.
    Binding,
    /// A key ID repeats, the keys pass [`Limits::keys`], their count or digest is not that of the manifest, or the site
    /// secret stays behind with no key of the names ([`names_key`](crate::auth::names_key)). Refuse the stream.
    Keys,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open => f.write_str("the store is not closed: run the cut-over first"),
            Self::Changed => f.write_str("the mark record changed during the export"),
            Self::Key => f.write_str("the key of the export is not the key of the source authority"),
            Self::Signature => f.write_str("the signature of the manifest does not verify"),
            Self::Site => f.write_str("the stream names another relying-party ID"),
            Self::RecordBytes => f.write_str("a record has more bytes than the limits admit"),
            Self::Journal(error) => write!(f, "the journal of the export refused: {error}"),
            Self::Long => f.write_str("the journal has too many entries after the mark"),
            Self::Form => f.write_str("an item of the stream has no valid form or is out of order"),
            Self::Manifest => f.write_str("the manifest names other values than the header"),
            Self::Count(Some(kind)) => write!(
                f,
                "the count of the records of {kind:?} is not the count of the manifest"
            ),
            Self::Count(None) => f.write_str("the count of the journal entries is not the count of the manifest"),
            Self::Digest(Some(kind)) => {
                write!(
                    f,
                    "the digest of the records of {kind:?} is not the digest of the manifest"
                )
            }
            Self::Digest(None) => f.write_str("the digest of the journal entries is not the digest of the manifest"),
            Self::Incomplete => f.write_str("the stream ended before its manifest, or a write waits"),
            Self::Floor => f.write_str("the reading of the destination is not after the reading of the export"),
            Self::Time => f.write_str("the reading of the export has no known bound"),
            Self::Occupied => f.write_str("the destination holds another import"),
            Self::Started => f.write_str("a start opened the destination"),
            Self::Binding => f.write_str("the binding gave an output that the export did not ask for"),
            Self::Keys => f.write_str("the keys repeat an ID, pass the limit, differ from the manifest, or miss one"),
        }
    }
}

impl core::error::Error for Error {}

/// The count of each case of a move: the records of each kind that the stream holds, in the order of their numbers,
/// the journal entries after the low-water mark, and each custody key in the order of the stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The count of the records of each kind of [`Form::Record`].
    pub records: Vec<(Kind, u64)>,
    /// The count of the journal entries.
    pub entries: u64,
    /// Sealed provider grants that need new consent because the import did not carry the site secret.
    /// Only [`Import::finish`](crate::auth::Import::finish) knows the destination custody.
    pub ended_provider_grants: u64,
    /// Each key and secret that the stream carries sealed.
    pub sealed: Vec<(KeyId, Item)>,
    /// Each key and secret that stays behind in the custody of the source.
    pub stayed: Vec<(KeyId, Item)>,
}

impl Report {
    /// Adds the key `id` of `item` to the report: sealed with the encapsulation and the ciphertext of `parts`, or staying
    /// behind with none. Refuses a repeated ID or a key past `limits`.
    fn key(&mut self, id: KeyId, item: Item, parts: Option<(&[u8], &[u8])>, limits: Limits) -> Result<(), Error> {
        let mut keys = self.sealed.iter().chain(&self.stayed);
        let count = keys.clone().count();
        (count < limits.keys && keys.all(|(other, _)| *other != id)).ok_or(Error::Keys)?;
        match parts {
            Some(_) => self.sealed.push((id, item)),
            None => self.stayed.push((id, item)),
        }
        Ok(())
    }
}

/// The count and the digest of the items of one kind, or of the journal.
#[derive(Clone, Debug)]
struct Tally {
    count: u64,
    digest: Sha256,
}

impl Tally {
    fn new() -> Self {
        Self {
            count: 0,
            digest: Sha256::new(),
        }
    }

    fn add(&mut self, item: &[u8]) {
        self.count = self.count.saturating_add(1);
        self.digest.update(item);
    }
}

/// The values of the header of a stream, which the manifest names again.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Header {
    authority: Id<Authority>,
    rp_id: String,
    /// The origin of the site, then each related origin.
    origins: Vec<String>,
    /// The instance that the cut-over activated.
    generation: Instance,
    /// The low-water mark of the store.
    mark: Mark,
}

impl Header {
    fn values(&self) -> [Value<'_>; 5] {
        [
            self.authority.to_cbor(),
            Value::Text(&self.rp_id),
            Value::Array(self.origins.iter().map(|origin| Value::Text(origin)).collect()),
            Value::Unsigned(self.generation.0),
            mark_form(&self.mark),
        ]
    }

    /// The values of `items`, the five items that [`Self::values`] gave.
    fn read(items: &[Value<'_>]) -> Option<Self> {
        let [
            authority,
            Value::Text(rp_id),
            Value::Array(origins),
            Value::Unsigned(generation),
            mark,
        ] = items
        else {
            return None;
        };
        let origins = origins
            .iter()
            .map(|origin| match origin {
                Value::Text(origin) => Some(String::from(*origin)),
                _ => None,
            })
            .collect::<Option<_>>()?;
        Some(Self {
            authority: Id::from_cbor(authority).ok()?,
            rp_id: String::from(*rp_id),
            origins,
            generation: Instance(*generation),
            mark: mark_of(mark)?,
        })
    }
}

/// The form `[sequence, link]` of a mark.
fn mark_form(mark: &Mark) -> Value<'_> {
    Value::Array(vec![Value::Unsigned(mark.sequence.0), Value::Bytes(&mark.link.0)])
}

fn mark_of(value: &Value<'_>) -> Option<Mark> {
    let Value::Array(items) = value else {
        return None;
    };
    let [Value::Unsigned(sequence), Value::Bytes(link)] = items.as_slice() else {
        return None;
    };
    Some(Mark {
        sequence: Sequence(*sequence),
        link: Link((*link).try_into().ok()?),
    })
}

/// The form `[seconds, nanoseconds]` of a time.
fn time_form(time: Duration) -> Value<'static> {
    Value::Array(vec![
        Value::Unsigned(time.as_secs()),
        Value::Unsigned(u64::from(time.subsec_nanos())),
    ])
}

fn time_of(value: &Value<'_>) -> Option<Duration> {
    let Value::Array(items) = value else {
        return None;
    };
    let [Value::Unsigned(seconds), Value::Unsigned(nanos)] = items.as_slice() else {
        return None;
    };
    Some(Duration::new(
        *seconds,
        u32::try_from(*nanos).ok().filter(|nanos| *nanos < 1_000_000_000)?,
    ))
}

/// The item of the record `record` at `key`: `["record", key, version, end, data]`, with the end null for none.
fn record_item(key: &Key, record: &Record) -> Vec<u8> {
    cbor::form([
        Value::Text(RECORD),
        Value::Bytes(key.as_bytes()),
        record.version.to_cbor(),
        record.end.map_or(Value::Null, time_form),
        Value::Bytes(&record.data),
    ])
    .into_vec()
}

/// The item of the custody key `id` of `item`: `["key", id, item, [encapsulation, ciphertext]]`, with null in place
/// of the array for a key that stays behind.
fn key_item(id: KeyId, item: Item, parts: Option<(&[u8], &[u8])>) -> Vec<u8> {
    let id = id.to_bytes();
    cbor::form([
        Value::Text(KEY),
        Value::Bytes(&id),
        Value::Unsigned(item.number()),
        parts.map_or(Value::Null, |(encapsulation, ciphertext)| {
            Value::Array(vec![Value::Bytes(encapsulation), Value::Bytes(ciphertext)])
        }),
    ])
    .into_vec()
}

/// The item of the journal entry `entry`: `["entry", sequence, data]`.
fn entry_item(entry: &Entry) -> Vec<u8> {
    cbor::form([
        Value::Text(ENTRY),
        Value::Unsigned(entry.sequence.0),
        Value::Bytes(&entry.data),
    ])
    .into_vec()
}

/// The limits of one item of a stream of records within `limits`.
fn item_limits(limits: Limits) -> Limits {
    Limits {
        bytes: limits.bytes.saturating_add(ITEM_OVERHEAD),
        depth: 4,
        items: ITEM_ITEMS,
        map_keys: 0,
        string_bytes: limits.bytes.max(ITEM_OVERHEAD),
        ..limits
    }
}

/// The step of an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Read {
    /// The first read of the mark record.
    Mark,
    /// The pages of the records of each kind.
    Records,
    /// The pages of the journal after the mark.
    Journal,
    /// The second read of the mark record, which shows that no write changed the store.
    Check,
    Done,
}

/// The export of a closed store: a sans-I/O reader of the store, as the commit driver is. [`Exporter::effect`] gives
/// the next read, a [`driver::Effect`], and the binding executes it ([`driver::execute`]). [`Exporter::give`] takes its
/// output and gives the bytes of the stream that it made. After the last read, [`Exporter::finish`] gives the manifest
/// to sign.
///
/// The export reads the mark record, each kind of [`Form::Record`] in pages of [`driver::PAGE`] records, the journal
/// after the mark in pages, and the mark record again. Thus its work grows with the count of records, and it holds at
/// most one page.
#[derive(Debug)]
pub struct Exporter {
    header: Header,
    /// The public key of the key that signs the manifest.
    public: Vec<u8>,
    limits: Limits,
    read: Read,
    mark_key: Key,
    /// The mark record of the first read.
    first: Option<Record>,
    /// The kinds that the export still reads, the current one first.
    kinds: VecDeque<Kind>,
    /// The prefix of the current kind.
    prefix: Key,
    after: Option<Key>,
    tallies: Vec<(Kind, Tally)>,
    journal: Tally,
    head: Mark,
    keys: Tally,
    report: Report,
}

impl Exporter {
    /// The export of the authority `authority`, whose passkeys have the relying party `rp`, under the key `key`. Run it
    /// on a store that the cut-over closed. Each record and each journal entry stays within `limits`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Key`] for a key that is not of the default composite profile, ML-DSA-65 + ECDSA P-256.
    pub fn new(authority: Id<Authority>, rp: &RelyingParty, key: &Handle, limits: Limits) -> Result<Self, Error> {
        (key.algorithm() == Algorithm::default()).ok_or(Error::Key)?;
        let origins = core::iter::once(rp.origin())
            .chain(rp.related().iter().map(String::as_str))
            .map(String::from)
            .collect();
        let kinds: VecDeque<Kind> = held().filter(|kind| *kind != Kind::Mark).collect();
        let prefix = whole(*kinds.front().expect("an export holds the credentials"));
        Ok(Self {
            header: Header {
                authority,
                rp_id: String::from(rp.id()),
                origins,
                generation: Instance(0),
                mark: Mark::EMPTY,
            },
            public: key.public_key(),
            limits,
            read: Read::Mark,
            mark_key: record::mark_key(),
            first: None,
            kinds,
            prefix,
            after: None,
            tallies: Vec::new(),
            journal: Tally::new(),
            head: Mark::EMPTY,
            keys: Tally::new(),
            report: Report::default(),
        })
    }

    /// The next read of the store, or `None` after the last one.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn effect(&self) -> Option<Effect<'_>> {
        match self.read {
            Read::Mark | Read::Check => Some(Effect::Read(&self.mark_key)),
            Read::Records => Some(Effect::Range(&self.prefix, self.after.as_ref(), driver::PAGE)),
            Read::Journal => Some(Effect::ReadJournal(self.head.sequence, driver::PAGE)),
            Read::Done => None,
        }
    }

    /// Takes the output of the last read, and gives the bytes of the stream that it made, which can be none. Write them
    /// to the stream in the order of the calls.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One encode and one digest of each record or entry of the page.
    ///
    /// # Errors
    ///
    /// [`Error::Open`] for a store that the cut-over did not close. [`Error::RecordBytes`] for a record past the limits.
    /// [`Error::Journal`] and [`Error::Long`] for a journal that a restore cannot take. [`Error::Changed`] when the mark
    /// record changed during the export. [`Error::Binding`] for an output of another read. After an error, the export is
    /// not valid.
    pub fn give(&mut self, output: Output) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match (self.read, output) {
            (Read::Mark, Output::Read(Some(record))) => {
                let state = record::State::read(&record, self.limits).map_err(|_| Error::Open)?;
                self.header.generation = state.closed.ok_or(Error::Open)?;
                self.header.mark = state.mark;
                self.head = state.mark;
                out = self.header_item();
                let item = record_item(&self.mark_key, &record);
                self.tally(Kind::Mark).add(&item);
                out.extend(item);
                self.first = Some(record);
                self.read = Read::Records;
            }
            (Read::Mark, Output::Read(None)) => return Err(Error::Open),
            (Read::Records, Output::Range(page)) => {
                let kind = *self.kinds.front().ok_or(Error::Binding)?;
                // A held kind with no record still names its count and digest in the manifest.
                self.tally(kind);
                for (key, record) in &page {
                    let ordered = self.after.as_ref().is_none_or(|after| key > after);
                    (Kind::of(key) == Some(kind) && ordered).ok_or(Error::Binding)?;
                    (record.data.len() <= self.limits.bytes).ok_or(Error::RecordBytes)?;
                    self.after = Some(key.clone());
                    let item = record_item(key, record);
                    self.tally(kind).add(&item);
                    out.extend(item);
                }
                if page.len() < driver::PAGE.get() {
                    self.kinds.pop_front();
                    self.after = None;
                    match self.kinds.front() {
                        Some(next) => self.prefix = whole(*next),
                        None => self.read = Read::Journal,
                    }
                }
            }
            (Read::Journal, Output::Journal(page)) if page.is_empty() => self.read = Read::Check,
            (Read::Journal, Output::Journal(page)) => {
                let count = self.journal.count.saturating_add(page.len() as u64);
                (count <= driver::RESTORE_ENTRIES_MAX as u64).ok_or(Error::Long)?;
                // One page at a time: a history of the page checks each sequence and link from the last head.
                let mut history = History::new(self.head);
                history.extend(&page, self.limits).map_err(Error::Journal)?;
                self.head = history.head();
                for entry in &page {
                    let item = entry_item(entry);
                    self.journal.add(&item);
                    out.extend(item);
                }
            }
            (Read::Check, Output::Read(record)) => {
                (record == self.first).ok_or(Error::Changed)?;
                self.read = Read::Done;
            }
            _ => return Err(Error::Binding),
        }
        Ok(out)
    }

    /// Adds `sealed`, a key or a secret of the source that [`Custody::seal`](crate::custody::Custody::seal) sealed to the
    /// recipient of the destination, after the last read. Gives the bytes of its item.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Incomplete`] before the last read, and [`Error::Keys`] for a repeated ID or a key past [`Limits::keys`].
    pub fn sealed(&mut self, sealed: &Sealed) -> Result<Vec<u8>, Error> {
        self.key(sealed.id(), sealed.item(), Some(sealed.parts()))
    }

    /// Names the key or the secret `id` of `item` that cannot leave its custody
    /// ([`custody::Error::Bound`](crate::custody::Error::Bound)), after the last read. It stays behind, and the
    /// destination makes a new one. Gives the bytes of its item.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// As [`Exporter::sealed`].
    pub fn stays(&mut self, id: KeyId, item: Item) -> Result<Vec<u8>, Error> {
        self.key(id, item, None)
    }

    fn key(&mut self, id: KeyId, item: Item, parts: Option<(&[u8], &[u8])>) -> Result<Vec<u8>, Error> {
        (self.read == Read::Done).ok_or(Error::Incomplete)?;
        self.report.key(id, item, parts, self.limits)?;
        let item = key_item(id, item, parts);
        self.keys.add(&item);
        Ok(item)
    }

    /// The tally of `kind`. The export reads the kinds in order, so a new kind is the last one.
    fn tally(&mut self, kind: Kind) -> &mut Tally {
        if self.tallies.last().is_none_or(|(last, _)| *last != kind) {
            self.tallies.push((kind, Tally::new()));
        }
        &mut self
            .tallies
            .last_mut()
            .expect("the tally of the kind is the last one")
            .1
    }

    fn header_item(&self) -> Vec<u8> {
        let mut items = vec![Value::Text(FORMAT)];
        items.extend(self.header.values());
        items.push(Value::Bytes(&self.public));
        cbor::form(items).into_vec()
    }

    /// The manifest of the export at `now`, after the last read and each key: the values of the header, the journal
    /// head, the latest time of `now`, and the count and digest of each held kind, in the order of their numbers, of the
    /// journal, and of the keys.
    /// Sign its message with the key of the export ([`Custody::sign`](crate::custody::Custody::sign)).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Incomplete`] before the last read, and [`Error::Time`] for a reading with no known bound.
    pub fn finish(mut self, now: Reading) -> Result<Unsigned, Error> {
        (self.read == Read::Done).ok_or(Error::Incomplete)?;
        let latest = now.latest().map_err(|_| Error::Time)?;
        self.tallies.sort_by_key(|(kind, _)| *kind);
        let tallies: Vec<(Kind, u64, [u8; 32])> = self
            .tallies
            .iter()
            .map(|(kind, tally)| (*kind, tally.count, tally.digest.finish()))
            .collect();
        let (journal, keys) = (self.journal.digest.finish(), self.keys.digest.finish());
        let mut items = vec![Value::Text(MANIFEST)];
        items.extend(self.header.values());
        items.extend([
            mark_form(&self.head),
            time_form(latest),
            Value::Array(
                tallies
                    .iter()
                    .map(|(kind, count, digest)| {
                        Value::Array(vec![
                            Value::Unsigned(u64::from(*kind as u8)),
                            Value::Unsigned(*count),
                            Value::Bytes(digest),
                        ])
                    })
                    .collect(),
            ),
            Value::Array(vec![Value::Unsigned(self.journal.count), Value::Bytes(&journal)]),
            Value::Array(vec![Value::Unsigned(self.keys.count), Value::Bytes(&keys)]),
        ]);
        let manifest = cbor::form(items).into_vec();
        let report = Report {
            records: tallies.iter().map(|(kind, count, _)| (*kind, *count)).collect(),
            entries: self.journal.count,
            ..self.report
        };
        Ok(Unsigned {
            manifest,
            public: self.public,
            report,
        })
    }
}

/// The prefix of the whole kind `kind`: the byte of the kind alone.
fn whole(kind: Kind) -> Key {
    kind.key(&[]).expect("a key of one byte is valid")
}

/// The manifest of an export, before its signature.
#[derive(Debug)]
pub struct Unsigned {
    manifest: Vec<u8>,
    public: Vec<u8>,
    report: Report,
}

impl Unsigned {
    /// The bytes that the key of the export signs: the manifest.
    #[must_use]
    pub fn message(&self) -> &[u8] {
        &self.manifest
    }

    /// The last item of the stream, with `signature`, and the report of the export. Write the item after each byte that
    /// [`Exporter::give`] gave.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One composite signature check.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] when `signature` is not a signature of the manifest by the key of the export.
    pub fn sign(self, signature: &[u8]) -> Result<(Vec<u8>, Report), Error> {
        verify(&self.public, &self.manifest, signature, Limits::default())?;
        let item = Value::Array(vec![
            Value::Text(SIGNED),
            Value::Bytes(&self.manifest),
            Value::Bytes(signature),
        ]);
        let item = cbor::encode(&item, Limits::FORM).expect("the last item has no map");
        Ok((item, self.report))
    }
}

/// Checks that `signature` is a signature of `manifest` by the key `public` of the default composite profile.
fn verify(public: &[u8], manifest: &[u8], signature: &[u8], limits: Limits) -> Result<(), Error> {
    let key = Verifier::from_bytes(Algorithm::default(), public).ok_or(Error::Key)?;
    let mut budget = SignatureBudget::new(&limits);
    let verified = key
        .verify(manifest, signature, &mut budget)
        .map_err(|_| Error::Signature)?;
    verified.ok_or(Error::Signature)
}

/// The step of an import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The header.
    Header,
    /// The mark record, which the import writes first.
    Mark,
    /// The records of the held kinds.
    Records,
    /// The journal entries.
    Journal,
    /// The custody keys.
    Keys,
    /// The manifest checked.
    Checked,
}

/// A write of the importer that waits for its binding.
#[derive(Debug)]
enum Write {
    Records(Vec<(Key, Record)>),
    Journal(Mark, Vec<Entry>),
}

/// A write into a store that no start opened ([`store::Import`]), which the binding executes ([`install`]).
#[derive(Debug)]
pub enum Install<'a> {
    /// [`store::Import::install`] of the records.
    Records(&'a [(Key, Record)]),
    /// [`store::Import::install_journal`] of the entries after the mark.
    Journal(Mark, &'a [Entry]),
}

/// The result of the write `effect` on `binding`, for [`Importer::give`].
///
/// Cost class: [`External`](crate::limits::Class::External). One write of the binding.
///
/// # Errors
///
/// The error of the binding. The import stops, and the destination stays inactive.
pub async fn install<B: store::Import>(binding: &mut B, effect: Install<'_>) -> Result<Installed, <B as Store>::Error> {
    match effect {
        Install::Records(records) => binding.install(records).await,
        Install::Journal(after, entries) => binding.install_journal(after, entries).await,
    }
}

/// The import of a stream into a store that no start opened: a sans-I/O reader of the stream. [`Importer::read`] takes
/// the next item of the stream, and [`Importer::effect`] then gives each write that it waits for ([`install`]). After
/// the last item, [`Importer::finish`] gives the [`Checked`] value, the one input of [`driver::Driver::import`].
///
/// The import writes the closed mark record of the stream first, so each start of the destination refuses until the
/// activation, also after a partial import. It writes the records of a page, or of at most 1 MiB, in one write, and
/// it holds at most one write and one item.
#[derive(Debug)]
pub struct Importer {
    rp_id: String,
    pin: [u8; 32],
    limits: Limits,
    step: Step,
    header: Option<Header>,
    /// The public key of the stream, which has the fingerprint of the operator.
    public: Vec<u8>,
    /// The key of the last record.
    last: Option<Key>,
    batch: Vec<(Key, Record)>,
    batch_bytes: usize,
    entries: Vec<Entry>,
    /// The head after which the entries of `entries` follow.
    after: Mark,
    /// The head of the entries of the stream so far.
    head: Mark,
    waiting: VecDeque<Write>,
    tallies: Vec<(Kind, Tally)>,
    journal: Tally,
    keys: Tally,
    sealed: Vec<Sealed>,
    report: Report,
    /// The latest time of the reading of the export, after the manifest checked.
    time: Option<Duration>,
}

impl Importer {
    /// The import of a stream for the relying-party ID `rp_id` of the destination ([`RelyingParty::id`]), under the key
    /// with the fingerprint `pin` ([`fingerprint`]), which the operator takes from the export. Each record and entry
    /// stays within `limits`, and each item of the stream within these limits and 16 KiB more.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn new(rp_id: &str, pin: [u8; 32], limits: Limits) -> Self {
        Self {
            rp_id: String::from(rp_id),
            pin,
            limits,
            step: Step::Header,
            header: None,
            public: Vec::new(),
            last: None,
            batch: Vec::new(),
            batch_bytes: 0,
            entries: Vec::new(),
            after: Mark::EMPTY,
            head: Mark::EMPTY,
            waiting: VecDeque::new(),
            tallies: Vec::new(),
            journal: Tally::new(),
            keys: Tally::new(),
            sealed: Vec::new(),
            report: Report::default(),
            time: None,
        }
    }

    /// Reads the item at the start of `input`, and gives the count of its bytes. `None` when `input` is empty or ends in
    /// the item: give more bytes of the stream, or call [`Importer::finish`] at its end. An item past its bound refuses
    /// with [`Error::Form`], so a buffer of the stream never holds more than one bounded item and the bytes of one read.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One decode and one digest of the item, and one composite
    /// signature check at the manifest.
    ///
    /// # Errors
    ///
    /// [`Error::Incomplete`] while a write waits. [`Error::Form`] for an item with no valid form, out of order, or after
    /// the manifest. At the header: [`Error::Key`] for a key without the fingerprint of the import, and [`Error::Site`]
    /// for another relying-party ID. [`Error::RecordBytes`] for a record past the limits, and [`Error::Journal`] with
    /// [`journal::Error::Missing`] for a gap in the journal. At the manifest: [`Error::Signature`], [`Error::Manifest`],
    /// [`Error::Journal`] for a missing journal, [`Error::Count`], and [`Error::Digest`]. After an error, the import is
    /// not valid, and the destination stays inactive.
    pub fn read(&mut self, input: &[u8]) -> Result<Option<usize>, Error> {
        self.waiting.is_empty().ok_or(Error::Incomplete)?;
        if input.is_empty() {
            return Ok(None);
        }
        (self.step != Step::Checked).ok_or(Error::Form)?;
        let (value, rest) = match cbor::decode_prefix(input, item_limits(self.limits)) {
            Ok(decoded) => decoded,
            Err(cbor::Error::Truncated) => return Ok(None),
            Err(_) => return Err(Error::Form),
        };
        let length = input.len() - rest.len();
        let item = input.get(..length).ok_or(Error::Form)?;
        let Value::Array(items) = &value else {
            return Err(Error::Form);
        };
        let Some((Value::Text(tag), fields)) = items.split_first() else {
            return Err(Error::Form);
        };
        match (self.step, *tag) {
            (Step::Header, FORMAT) => self.header(fields)?,
            (Step::Mark | Step::Records, RECORD) => self.record(fields, item)?,
            (Step::Records | Step::Journal, ENTRY) => self.entry(fields, item)?,
            (Step::Journal | Step::Keys, KEY) => self.key(fields, item)?,
            (Step::Records | Step::Journal | Step::Keys, SIGNED) => self.signed(fields)?,
            _ => return Err(Error::Form),
        }
        Ok(Some(length))
    }

    fn header(&mut self, fields: &[Value<'_>]) -> Result<(), Error> {
        let Some((values, [Value::Bytes(public)])) = fields.split_first_chunk::<5>() else {
            return Err(Error::Form);
        };
        let header = Header::read(values).ok_or(Error::Form)?;
        let key = (*public).try_into().map_err(|_| Error::Key)?;
        (cose::fingerprint(key) == self.pin).ok_or(Error::Key)?;
        (header.rp_id == self.rp_id).ok_or(Error::Site)?;
        self.public = public.to_vec();
        self.after = header.mark;
        self.head = header.mark;
        self.header = Some(header);
        self.step = Step::Mark;
        Ok(())
    }

    fn record(&mut self, fields: &[Value<'_>], item: &[u8]) -> Result<(), Error> {
        let [Value::Bytes(key), version, end, Value::Bytes(data)] = fields else {
            return Err(Error::Form);
        };
        let key = Key::new(key).map_err(|_| Error::Form)?;
        let kind = Kind::of(&key).ok_or(Error::Form)?;
        let end = match end {
            Value::Null => None,
            end => Some(time_of(end).ok_or(Error::Form)?),
        };
        (data.len() <= self.limits.bytes).ok_or(Error::RecordBytes)?;
        let record = Record {
            version: AuthorityVersion::from_cbor(version).map_err(|_| Error::Form)?,
            end,
            data: (*data).into(),
        };
        if self.step == Step::Mark {
            // The closed mark record of the header, which the first write lands alone.
            let state = record::State::read(&record, self.limits).map_err(|_| Error::Form)?;
            let header = self.header.as_ref().ok_or(Error::Form)?;
            let closed = state.closed == Some(header.generation) && state.mark == header.mark;
            (kind == Kind::Mark && closed).ok_or(Error::Form)?;
            self.tally(Kind::Mark).add(item);
            self.waiting.push_back(Write::Records(vec![(key, record)]));
            self.step = Step::Records;
            return Ok(());
        }
        let ordered = self.last.as_ref().is_none_or(|last| key > *last);
        (ordered && kind != Kind::Mark && form(kind) == Form::Record).ok_or(Error::Form)?;
        self.tally(kind).add(item);
        self.batch_bytes = self.batch_bytes.saturating_add(record.data.len());
        self.last = Some(key.clone());
        self.batch.push((key, record));
        if self.batch.len() >= BATCH.get() || self.batch_bytes >= BATCH_BYTES {
            self.flush_records();
        }
        Ok(())
    }

    fn entry(&mut self, fields: &[Value<'_>], item: &[u8]) -> Result<(), Error> {
        if self.step == Step::Records {
            self.flush_records();
            self.step = Step::Journal;
        }
        let [Value::Unsigned(sequence), Value::Bytes(data)] = fields else {
            return Err(Error::Form);
        };
        let expected = Sequence(self.head.sequence.0.checked_add(1).ok_or(Error::Form)?);
        (Sequence(*sequence) == expected).ok_or(Error::Journal(journal::Error::Missing(expected)))?;
        (self.journal.count < driver::RESTORE_ENTRIES_MAX as u64).ok_or(Error::Long)?;
        (data.len() <= self.limits.bytes).ok_or(Error::RecordBytes)?;
        self.journal.add(item);
        self.head = Mark::of(expected, data);
        self.entries.push(Entry {
            sequence: expected,
            data: (*data).into(),
        });
        if self.entries.len() >= BATCH.get() {
            self.flush_entries();
        }
        Ok(())
    }

    fn key(&mut self, fields: &[Value<'_>], item: &[u8]) -> Result<(), Error> {
        let [Value::Bytes(id), Value::Unsigned(number), parts] = fields else {
            return Err(Error::Form);
        };
        let id = KeyId::from_bytes((*id).try_into().map_err(|_| Error::Form)?);
        let held = Item::from_number(*number).ok_or(Error::Form)?;
        let sealed = match parts {
            Value::Null => None,
            Value::Array(parts) => match parts.as_slice() {
                [Value::Bytes(encapsulation), Value::Bytes(ciphertext)] => {
                    Some(Sealed::from_parts(id, held, encapsulation, ciphertext).ok_or(Error::Form)?)
                }
                _ => return Err(Error::Form),
            },
            _ => return Err(Error::Form),
        };
        self.report
            .key(id, held, sealed.as_ref().map(Sealed::parts), self.limits)?;
        self.keys.add(item);
        self.sealed.extend(sealed);
        self.step = Step::Keys;
        Ok(())
    }

    fn signed(&mut self, fields: &[Value<'_>]) -> Result<(), Error> {
        self.flush_records();
        if !self.entries.is_empty() {
            self.flush_entries();
        }
        let [Value::Bytes(manifest), Value::Bytes(signature)] = fields else {
            return Err(Error::Form);
        };
        verify(&self.public, manifest, signature, self.limits)?;
        let Ok(Value::Array(items)) = cbor::decode(manifest, item_limits(self.limits)) else {
            return Err(Error::Form);
        };
        let Some((Value::Text(MANIFEST), items)) = items.split_first() else {
            return Err(Error::Form);
        };
        let Some((
            values,
            [
                head,
                time,
                Value::Array(kinds),
                Value::Array(journal),
                Value::Array(keys),
            ],
        )) = items.split_first_chunk::<5>()
        else {
            return Err(Error::Form);
        };
        (Header::read(values).as_ref() == self.header.as_ref()).ok_or(Error::Manifest)?;
        let (head, time) = (mark_of(head).ok_or(Error::Form)?, time_of(time).ok_or(Error::Form)?);
        // The cut-over appends a floor entry after the mark, so a stream with no entry has a missing journal.
        let next = Sequence(self.head.sequence.0.saturating_add(1));
        let whole = self.journal.count > 0 && self.head.sequence >= head.sequence;
        whole.ok_or(Error::Journal(journal::Error::Missing(next)))?;
        let [Value::Unsigned(count), Value::Bytes(digest)] = journal.as_slice() else {
            return Err(Error::Form);
        };
        (*count == self.journal.count).ok_or(Error::Count(None))?;
        (*digest == self.journal.digest.finish()).ok_or(Error::Digest(None))?;
        (head == self.head).ok_or(Error::Journal(journal::Error::Changed(head.sequence)))?;
        let [Value::Unsigned(count), Value::Bytes(digest)] = keys.as_slice() else {
            return Err(Error::Form);
        };
        (*count == self.keys.count && *digest == self.keys.digest.finish()).ok_or(Error::Keys)?;
        let mut listed = kinds.iter();
        for kind in held() {
            let Some(Value::Array(listing)) = listed.next() else {
                return Err(Error::Form);
            };
            let [Value::Unsigned(number), Value::Unsigned(count), Value::Bytes(digest)] = listing.as_slice() else {
                return Err(Error::Form);
            };
            (*number == u64::from(kind as u8)).ok_or(Error::Form)?;
            let (found, found_digest) = self.found(kind);
            (*count == found).ok_or(Error::Count(Some(kind)))?;
            (*digest == found_digest).ok_or(Error::Digest(Some(kind)))?;
        }
        listed.next().is_none().ok_or(Error::Form)?;
        self.time = Some(time);
        self.step = Step::Checked;
        Ok(())
    }

    /// The count and the digest of the records of `kind` in the stream.
    fn found(&self, kind: Kind) -> (u64, [u8; 32]) {
        self.tallies.iter().find(|(tallied, _)| *tallied == kind).map_or_else(
            || (0, Sha256::new().finish()),
            |(_, tally)| (tally.count, tally.digest.finish()),
        )
    }

    /// The tally of `kind`. The stream holds the mark record first, then the kinds in order, so a new kind is the last one.
    fn tally(&mut self, kind: Kind) -> &mut Tally {
        if self.tallies.last().is_none_or(|(last, _)| *last != kind) {
            self.tallies.push((kind, Tally::new()));
        }
        &mut self
            .tallies
            .last_mut()
            .expect("the tally of the kind is the last one")
            .1
    }

    fn flush_records(&mut self) {
        if !self.batch.is_empty() {
            self.waiting.push_back(Write::Records(mem::take(&mut self.batch)));
            self.batch_bytes = 0;
        }
    }

    fn flush_entries(&mut self) {
        self.waiting
            .push_back(Write::Journal(self.after, mem::take(&mut self.entries)));
        self.after = self.head;
    }

    /// The next write that the import waits for, or `None`. Execute it ([`install`]), and give its result to
    /// [`Importer::give`] before the next read.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn effect(&self) -> Option<Install<'_>> {
        self.waiting.front().map(|write| match write {
            Write::Records(records) => Install::Records(records),
            Write::Journal(after, entries) => Install::Journal(*after, entries),
        })
    }

    /// Takes the result of the write of [`Importer::effect`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Occupied`] for a destination that holds another import, [`Error::Started`] for a destination that a
    /// start opened, and [`Error::Binding`] when no write waits.
    pub fn give(&mut self, installed: Installed) -> Result<(), Error> {
        self.waiting.pop_front().ok_or(Error::Binding)?;
        match installed {
            Installed::Accepted => Ok(()),
            Installed::Occupied => Err(Error::Occupied),
            Installed::Open => Err(Error::Started),
        }
    }

    /// The checked stream at `now`, after its manifest and its last write: the one input of
    /// [`driver::Driver::import`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Incomplete`] before the manifest or while a write waits. [`Error::Floor`] when the earliest time of
    /// `now` is not after the latest time of the export, or `now` has no known bound.
    pub fn finish(self, now: Reading) -> Result<Checked, Error> {
        let (Step::Checked, true, Some(time), Some(header)) =
            (self.step, self.waiting.is_empty(), self.time, self.header.as_ref())
        else {
            return Err(Error::Incomplete);
        };
        (now.earliest().is_ok_and(|earliest| earliest > time)).ok_or(Error::Floor)?;
        Ok(Checked {
            source: header.generation,
            mark: header.mark,
            head: self.head,
            report: Report {
                records: held().map(|kind| (kind, self.found(kind).0)).collect(),
                entries: self.journal.count,
                ..self.report
            },
            sealed: self.sealed,
            public: self.public,
        })
    }
}

/// A stream that the importer checked whole: its key, its relying-party ID, its signature, and the count and digest of
/// each kind, of the journal, and of the keys. Only it activates the destination ([`driver::Driver::import`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    source: Instance,
    mark: Mark,
    head: Mark,
    report: Report,
    sealed: Vec<Sealed>,
    public: Vec<u8>,
}

impl Checked {
    /// The count of each case of the import.
    #[must_use]
    pub const fn report(&self) -> &Report {
        &self.report
    }

    /// The sealed keys and secrets of the stream. Open each one in the custody of the destination
    /// ([`Custody::open`](crate::custody::Custody::open)) before its start.
    #[must_use]
    pub fn sealed(&self) -> &[Sealed] {
        &self.sealed
    }

    /// The public key that signed the stream: the key of the source authority, with the fingerprint of the import. When
    /// that key stays behind ([`Report::stayed`]), it verifies the credentials that it signed until they end
    /// ([`credential::Profile::with_key`](crate::credential::Profile::with_key)).
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// The closed instance of the source, the low-water mark, and the journal head of the stream.
    pub(crate) const fn marks(&self) -> (Instance, Mark, Mark) {
        (self.source, self.mark, self.head)
    }
}

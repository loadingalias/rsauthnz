//! The cases of an authority export ([`rsauthnz::export`]): the move of a store from one binding to another, and the
//! streams that an import refuses. Each case closes a source with the records of the seed, exports it, and imports the
//! stream into a destination that no start opened.

use core::time::Duration;

use rsauthnz::cbor::{self, Value};
use rsauthnz::export::{self, Checked, Error, Exporter, Form, Importer, Report as Counts, form, install};
use rsauthnz::limits::Limits;
use rsauthnz::passkey::{self, RelyingParty};
use rsauthnz::store::driver::{self, Effect, Lookup, Stamp, Status, execute};
use rsauthnz::store::{Import, Kind, Store};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::Key;

use super::bootstrap::Keys;
use super::{
    Build, Checked as Check, EFFECTS_MAX, Failure, Next, PAGE, Plan, Report, Run, Subject, authority, ensure, failed,
    key, now, seed,
};

/// A case of an authority export ([`moves`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Move {
    /// The import of a whole stream, and its activation ([`driver::Driver::import`]), give the destination each record
    /// of each kind of [`Form::Record`] with its version, end, and form, and no record of a kind of [`Form::Ended`].
    /// Each counter continues above each value of the source, a lookup finds a commit of the source, and the report of
    /// the import is the report of the export. Property: `NoCounterReuse`.
    RoundTrip,
    /// After a crash at each write of the activation, a start refuses with [`driver::Error::Closed`], or it serves the
    /// destination with each record of [`Self::RoundTrip`], so also with each session.
    Crash,
    /// After the cut-over ([`driver::Driver::cut_over`]), the source refuses a request and the start of a peer with
    /// [`driver::Error::Closed`]. A reopen serves it again, and the peer then joins.
    Closed,
    /// A stream of another relying-party ID refuses with [`Error::Site`] and writes nothing: the whole stream imports
    /// after it.
    Site,
    /// A stream under a key without the fingerprint of the import refuses with [`Error::Key`] and writes nothing.
    Key,
    /// A stream with a changed signature refuses with [`Error::Signature`], and the destination refuses each start.
    Signature,
    /// A stream with a changed record refuses with [`Error::Digest`], and the destination refuses each start.
    Digest,
    /// A stream with one record less refuses with [`Error::Count`], and the destination refuses each start.
    Count,
    /// A stream with no journal entry refuses with [`Error::Journal`], and the destination refuses each start.
    Journal,
    /// A stream with a gap in its journal refuses with [`Error::Journal`], and the destination refuses each start.
    Gap,
    /// An import at a reading that is not after the export, which would lower the replay floor, refuses with
    /// [`Error::Floor`], and the destination refuses each start.
    Floor,
    /// A stream that ends before its manifest gives no checked stream ([`Error::Incomplete`]), and the destination
    /// refuses each start.
    Partial,
    /// An import into a store that a start opened refuses with [`Error::Started`], and an import into a store that
    /// holds another import refuses with [`Error::Occupied`].
    Occupied,
}

impl Move {
    /// Each case, in the order of [`moves`].
    pub const ALL: [Self; 13] = [
        Self::RoundTrip,
        Self::Crash,
        Self::Closed,
        Self::Site,
        Self::Key,
        Self::Signature,
        Self::Digest,
        Self::Count,
        Self::Journal,
        Self::Gap,
        Self::Floor,
        Self::Partial,
        Self::Occupied,
    ];

    async fn check<S: Subject, D: Subject + Import>(self, source: S, make: &mut impl FnMut() -> D) -> Check {
        let exported = exported(source).await?;
        let mut binding = make();
        let items = &exported.items;
        // An import of `items` that refuses with `expected`.
        let refuses = async |binding: &mut D, items: &[Vec<u8>], expected: Error| -> Check {
            let found = import(binding, items, RP_ID, pin(), later()).await?;
            ensure(
                found.as_ref().err() == Some(&expected),
                &format!("the import gave {found:?}, not {expected:?}"),
            )
        };
        match self {
            Self::RoundTrip => {
                let checked = whole(&mut binding, &exported).await?;
                let destination = activate(binding, &checked).await?;
                arrived(exported, destination, &checked).await
            }
            Self::Crash => {
                for writes in 0..EFFECTS_MAX {
                    let mut binding = make();
                    let checked = whole(&mut binding, &exported).await?;
                    crash(binding.clone(), &checked, writes).await?;
                    if let Some(destination) = restarted(binding).await? {
                        return arrived(exported, destination, &checked).await;
                    }
                }
                Err("no start served after a whole activation".into())
            }
            Self::Closed => closed(exported).await,
            Self::Site | Self::Key => {
                let (site, fingerprint) = match self {
                    Self::Site => ("other.example", pin()),
                    _ => (RP_ID, [0; 32]),
                };
                let found = import(&mut binding, items, site, fingerprint, later()).await?;
                let expected = if self == Self::Site { Error::Site } else { Error::Key };
                ensure(found.err() == Some(expected), "the import took the header")?;
                let checked = whole(&mut binding, &exported).await?;
                activate(binding, &checked).await.map(drop)
            }
            Self::Signature => {
                let mut items = items.clone();
                let last = items.last_mut().ok_or("the stream has no item")?;
                *last = changed(last, 2);
                refuses(&mut binding, &items, Error::Signature).await?;
                inactive(binding).await
            }
            Self::Digest | Self::Count => {
                let grant = key(Kind::Grant, "g-1");
                let at = items
                    .iter()
                    .position(|item| record_key(item).as_ref() == Some(&grant))
                    .ok_or("the stream has no record of the grant")?;
                let mut items = items.clone();
                let expected = if self == Self::Digest {
                    items[at] = changed(&items[at], 4);
                    Error::Digest(Some(Kind::Grant))
                } else {
                    items.remove(at);
                    Error::Count(Some(Kind::Grant))
                };
                refuses(&mut binding, &items, expected).await?;
                inactive(binding).await
            }
            Self::Journal | Self::Gap => {
                let entries: Vec<usize> = (0..items.len()).filter(|at| is_entry(&items[*at])).collect();
                ensure(entries.len() >= 3, "the journal of the source has fewer than 3 entries")?;
                let first = entry_sequence(&items[entries[0]]).ok_or("an entry item has no sequence")?;
                let (dropped, missing): (Vec<usize>, u64) = if self == Self::Journal {
                    (entries, first)
                } else {
                    (vec![entries[1]], first + 1)
                };
                let kept: Vec<Vec<u8>> = (0..items.len())
                    .filter(|at| !dropped.contains(at))
                    .map(|at| items[at].clone())
                    .collect();
                let missing = rsauthnz::store::journal::Error::Missing(rsauthnz::store::Sequence(missing));
                refuses(&mut binding, &kept, Error::Journal(missing)).await?;
                inactive(binding).await
            }
            Self::Floor => {
                let found = import(&mut binding, items, RP_ID, pin(), now()).await?;
                ensure(
                    found.err() == Some(Error::Floor),
                    "an import at the reading of the export took it",
                )?;
                inactive(binding).await
            }
            Self::Partial => {
                refuses(&mut binding, &items[..items.len() - 1], Error::Incomplete).await?;
                inactive(binding).await
            }
            Self::Occupied => {
                refuses(&mut binding, &items[..items.len() - 1], Error::Incomplete).await?;
                refuses(&mut binding, items, Error::Occupied).await?;
                let mut opened = Run::started(make()).await?;
                refuses(&mut opened.binding, items, Error::Started).await
            }
        }
    }
}

/// Runs each case of an authority export from a source of `make_source` to a destination of `make_destination`. Each
/// gives a binding with an empty store and an empty journal, which no other caller uses. A case selects only a source
/// and a destination that declare a restore journal.
///
/// ```
/// use core::pin::pin;
/// use core::task::{Context, Poll, Waker};
///
/// use rsauthnz_conformance::memory::{Memory, Schedule};
/// use rsauthnz_conformance::suite;
///
/// let new = || Memory::new(Schedule::None);
/// let mut moves = pin!(suite::moves(new, new));
/// let Poll::Ready(report) = moves.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
///     unreachable!("the memory binding does no I/O");
/// };
/// assert!(report.failures.is_empty(), "{report}");
/// assert!(report.skipped.is_empty(), "{report}");
/// ```
pub async fn moves<S: Subject, D: Subject + Import>(
    mut make_source: impl FnMut() -> S,
    mut make_destination: impl FnMut() -> D,
) -> Report<Move> {
    let mut report = Report::default();
    let journaled =
        super::journaled(&make_source().declaration()) && super::journaled(&make_destination().declaration());
    for case in Move::ALL {
        if !journaled {
            report.skipped.push(case);
            continue;
        }
        let source = make_source();
        source.set_clock(now());
        let mut make = || {
            let destination = make_destination();
            destination.set_clock(later());
            destination
        };
        if let Err(detail) = case.check(source, &mut make).await {
            report.failures.push(Failure { case, detail });
        }
    }
    report
}

/// The relying-party ID of the source.
const RP_ID: &str = "app.example";

/// The filler of the key of the source authority.
const KEY: u8 = 9;

/// The relying party of `id`.
fn rp() -> RelyingParty {
    RelyingParty::new(
        authority(),
        RP_ID,
        &format!("https://{RP_ID}"),
        "Acme",
        passkey::Keys {
            challenges: [3; 32],
            names: [4; 32],
        },
        Limits::default(),
    )
    .expect("the relying party of the suite is valid")
}

/// The fingerprint of the key of the source authority, which the operator gives to the import.
fn pin() -> [u8; 32] {
    export::fingerprint(&Keys::new(KEY).handle())
}

/// The reading of an import: after the export at [`now`].
fn later() -> Reading {
    Reading::new(
        Duration::from_secs(1_010),
        Some(Duration::from_secs(1)),
        ReadingSource::Caller,
    )
}

/// The limits of a split of the stream of the suite into its items, and of a change of an item.
fn split() -> Limits {
    let mut limits = Limits::default();
    limits.bytes = usize::MAX;
    limits.items = usize::MAX;
    limits.string_bytes = usize::MAX;
    limits
}

/// A closed source and its stream.
struct Exported<S> {
    source: Run<S>,
    /// The stream, one item each.
    items: Vec<Vec<u8>>,
    counts: Counts,
    /// A stamp that the driver of the source gave before the cut-over.
    issued: Stamp,
}

/// The source of `binding` with the records of the seed, a revoked session, and a replaced grant, closed by a cut-over
/// at [`now`], and its stream.
async fn exported<S: Subject>(binding: S) -> Result<Exported<S>, String> {
    let mut source = Run::seeded(binding).await?;
    let session = key(Kind::Session, "s-1");
    source
        .commit(
            Build::new("revoke")
                .ends(&session, 1)
                .writes_until(&key(Kind::Session, "provider"), 1, Some(super::LATER))
                .writes_until(&key(Kind::ProviderSession, "sub"), 1, Some(super::LATER))
                .writes_until(&key(Kind::ProviderSession, "sid"), 1, Some(super::LATER))
                .done(),
            Plan::default(),
            "the revocation",
        )
        .await?;
    let grant = key(Kind::Grant, "g-1");
    let plan = Plan {
        replaced: vec![grant.clone()],
        ..Plan::default()
    };
    source
        .commit(
            Build::new("grant-2").replaces(&grant, 1, 2).done(),
            plan,
            "the grant change",
        )
        .await?;
    let issued = source
        .driver
        .allocate()
        .map_err(|error| format!("the counter of the source refused: {error}"))?;
    source.driver.cut_over(now());
    source.settle().await?;
    ensure(
        source.driver.status() == Status::Refused(driver::Error::Closed),
        "the cut-over did not close the source",
    )?;
    let keys = Keys::new(KEY);
    let refused = |what: &'static str| move |error: Error| format!("{what} refused: {error}");
    let mut exporter =
        Exporter::new(authority(), &rp(), &keys.handle(), Limits::default()).map_err(refused("the export"))?;
    let mut stream = Vec::new();
    for _ in 0..EFFECTS_MAX {
        let Some(effect) = exporter.effect() else {
            break;
        };
        let output = execute(&mut source.binding, effect).await;
        let output = output.map_err(failed("a read of the export"))?;
        stream.extend(exporter.give(output).map_err(refused("the export"))?);
    }
    let unsigned = exporter.finish(now()).map_err(refused("the manifest"))?;
    let signature = keys.sign(unsigned.message());
    let (last, counts) = unsigned.sign(&signature).map_err(refused("the signature"))?;
    stream.extend(last);
    let mut items = Vec::new();
    let mut rest = stream.as_slice();
    while !rest.is_empty() {
        let (_, after) =
            cbor::decode_prefix(rest, split()).map_err(|error| format!("the stream has no item: {error}"))?;
        items.push(rest[..rest.len() - after.len()].to_vec());
        rest = after;
    }
    Ok(Exported {
        source,
        items,
        counts,
        issued,
    })
}

/// The import of `items` into `binding` for the relying-party ID `rp_id`, under the key with the fingerprint `pin`,
/// checked at `at`: the checked stream, or the refusal of the import. `Err` for a failed write.
async fn import<D: Import>(
    binding: &mut D,
    items: &[Vec<u8>],
    rp_id: &str,
    pin: [u8; 32],
    at: Reading,
) -> Result<Result<Checked, Error>, String> {
    let mut importer = Importer::new(rp_id, pin, Limits::default());
    for item in items {
        match importer.read(item) {
            Ok(Some(read)) if read == item.len() => {}
            Ok(_) => return Err("the import did not read a whole item".into()),
            Err(error) => return Ok(Err(error)),
        }
        while let Some(effect) = importer.effect() {
            let installed = install(binding, effect)
                .await
                .map_err(failed("the write of the import"))?;
            if let Err(error) = importer.give(installed) {
                return Ok(Err(error));
            }
        }
    }
    Ok(importer.finish(at))
}

/// The import of the whole stream of `exported` into `binding`.
async fn whole<S, D: Import>(binding: &mut D, exported: &Exported<S>) -> Result<Checked, String> {
    import(binding, &exported.items, RP_ID, pin(), later())
        .await?
        .map_err(|error| format!("the import refused the whole stream: {error}"))
}

/// A driver on `binding` before the first effect of the activation of `checked`.
fn activation<D: Subject>(binding: D, checked: &Checked) -> Result<Run<D>, String> {
    let mut run = Run::new(binding)?;
    run.driver
        .import(checked, later())
        .map_err(|error| format!("the driver refused the import: {error}"))?;
    Ok(run)
}

/// A driver on `binding` that activated the import of `checked`.
async fn activate<D: Subject>(binding: D, checked: &Checked) -> Result<Run<D>, String> {
    let mut run = activation(binding, checked)?;
    run.settle().await?;
    run.serving()?;
    Ok(run)
}

/// The activation of `checked` on `binding`, cut before the write after its first `writes` writes.
async fn crash<D: Subject>(binding: D, checked: &Checked, mut writes: usize) -> Check {
    activation(binding, checked)?
        .steps(|effect| {
            let write = matches!(
                effect,
                Effect::Start(_) | Effect::Commit(..) | Effect::Remove(..) | Effect::Append(..) | Effect::Sync(_)
            );
            if write && writes == 0 {
                return Next::Stop;
            }
            writes -= usize::from(write);
            Next::Run(None)
        })
        .await
}

/// A driver that started on `binding`, or `None` when the start refuses with [`driver::Error::Closed`].
async fn restarted<D: Subject>(binding: D) -> Result<Option<Run<D>>, String> {
    let mut run = Run::new(binding)?;
    run.driver.start(later());
    run.settle().await?;
    match run.driver.status() {
        Status::Refused(driver::Error::Closed) => Ok(None),
        Status::Serving => Ok(Some(run)),
        status => Err(format!("a start of the destination gave {status:?}")),
    }
}

/// Checks that a start of a driver on `binding` refuses: the import wrote its closed mark record, and no activation
/// opened it.
async fn inactive<D: Subject>(binding: D) -> Check {
    ensure(
        restarted(binding).await?.is_none(),
        "a start serves a destination that no activation opened",
    )
}

/// Each record of `binding` whose key starts with `prefix`.
pub(super) async fn records<S: Store>(
    binding: &mut S,
    prefix: &Key,
) -> Result<Vec<(Key, rsauthnz::store::Record)>, String> {
    let mut all: Vec<(Key, rsauthnz::store::Record)> = Vec::new();
    for _ in 0..EFFECTS_MAX {
        let after = all.last().map(|(key, _)| key.clone());
        let page = binding
            .range(prefix, after.as_ref(), PAGE)
            .await
            .map_err(failed("range"))?;
        let full = page.len() >= PAGE.get();
        all.extend(page);
        if !full {
            return Ok(all);
        }
    }
    Err(format!("a kind has more than {} pages", EFFECTS_MAX))
}

/// Checks that `destination` holds each record of the source of `exported`, and continues its counters and its commits.
async fn arrived<S: Subject, D: Subject>(
    mut exported: Exported<S>,
    mut destination: Run<D>,
    checked: &Checked,
) -> Check {
    ensure(
        *checked.report() == exported.counts,
        "the report of the import is not the report of the export",
    )?;
    ensure(
        checked.report().records.contains(&(Kind::ProviderSession, 2)),
        "the move must keep both provider session indexes",
    )?;
    for kind in Kind::ALL {
        let prefix = kind.key(&[]).expect("a key of one byte is valid");
        match form(kind) {
            Form::Ended => ensure(
                records(&mut destination.binding, &prefix).await?.is_empty(),
                &format!("the destination holds a record of the ended kind {kind:?}"),
            )?,
            // The activation writes the mark record and the replay floor again.
            Form::Record if matches!(kind, Kind::Mark | Kind::ReplayFloor) => {}
            Form::Record => {
                for (key, record) in records(&mut exported.source.binding, &prefix).await? {
                    let found = Store::read(&mut destination.binding, &key)
                        .await
                        .map_err(failed("read"))?;
                    ensure(
                        found.as_ref() == Some(&record),
                        &format!("the destination lacks a record of {kind:?} as the source held it"),
                    )?;
                }
            }
        }
    }
    let next = destination
        .driver
        .allocate()
        .map_err(|error| format!("the counter of the destination refused: {error}"))?;
    ensure(
        next.identity > exported.issued.identity,
        "the destination gives stamps under an identity of the source",
    )?;
    let operation = seed().0.operation().clone();
    ensure(
        matches!(destination.lookup(&operation).await?, Lookup::Committed(_)),
        "a lookup of the destination does not find the commit of the seed",
    )
}

async fn closed<S: Subject>(mut exported: Exported<S>) -> Check {
    let source = &mut exported.source;
    let after = || Build::new("after").writes(&key(Kind::Session, "s-2"), 1).done();
    ensure(
        matches!(
            source.driver.submit(after(), Plan::default()),
            Err(driver::Error::Closed)
        ),
        "the source took a request after the cut-over",
    )?;
    let mut peer = Run::new(source.binding.clone())?;
    peer.driver.start(now());
    peer.settle().await?;
    ensure(
        peer.driver.status() == Status::Refused(driver::Error::Closed),
        "a peer of the source started after the cut-over",
    )?;
    source.driver.reopen(now());
    source.settle().await?;
    source.serving()?;
    source
        .commit(after(), Plan::default(), "a commit after the reopen")
        .await?;
    peer.start().await
}

/// Whether `item` is the item of a journal entry.
fn is_entry(item: &[u8]) -> bool {
    matches!(cbor::decode(item, split()), Ok(Value::Array(items)) if items.first() == Some(&Value::Text("entry")))
}

/// The sequence of the item of a journal entry.
fn entry_sequence(item: &[u8]) -> Option<u64> {
    match cbor::decode(item, split()).ok()? {
        Value::Array(items) => match items.as_slice() {
            [Value::Text("entry"), Value::Unsigned(sequence), _] => Some(*sequence),
            _ => None,
        },
        _ => None,
    }
}

/// The key of the item of a record.
fn record_key(item: &[u8]) -> Option<Key> {
    match cbor::decode(item, split()).ok()? {
        Value::Array(items) => match items.as_slice() {
            [Value::Text("record"), Value::Bytes(key), ..] => Key::new(key).ok(),
            _ => None,
        },
        _ => None,
    }
}

/// `item` with one changed byte in its item `at`, a byte string.
fn changed(item: &[u8], at: usize) -> Vec<u8> {
    let Ok(Value::Array(mut items)) = cbor::decode(item, split()) else {
        return item.to_vec();
    };
    let Some(Value::Bytes(bytes)) = items.get(at) else {
        return item.to_vec();
    };
    let mut bytes = bytes.to_vec();
    if let Some(last) = bytes.last_mut() {
        *last ^= 1;
    }
    items[at] = Value::Bytes(&bytes);
    cbor::encode(&Value::Array(items), split()).expect("a changed item has a form")
}

//! The records that the driver writes: the mark record ([`Kind::Mark`]) and the replay floor ([`Kind::ReplayFloor`]),
//! and the proposals of the driver's own commits.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;

use super::Error;
use crate::cbor::{self, Value};
use crate::id::{AuthorityVersion, Id, Principal};
use crate::limits::Limits;
use crate::store::journal::{Link, Mark};
use crate::store::{Instance, Kind, Record, Sequence, audit_record, earlier, floor_key};
use crate::time::{Reading, ReadingSource};
use crate::transition::{Audit, Key, OperationId, Proposal};

/// The first item of the CBOR form of the mark record. A start refuses a store with a form that is not this one or the
/// one of the release before ([`earlier::MARK`]), so raise the number with each changed record form.
// A new number also needs a new fuzz seed: see `export::FORMAT`.
const FORM: &str = "rsauthnz.store.mark.9";

/// The action of the commit that writes the mark record.
pub(super) const MARK: &str = "store.mark";
/// The action of the commit that writes the replay floor record.
pub(super) const REPLAY_FLOOR: &str = "store.replay-floor";
/// The action of the commit that ends a journal intent.
pub(super) const INTENT: &str = "store.intent";
/// The action of a commit of a restore, and of a completion.
pub(super) const RESTORE: &str = "store.restore";
/// The action of a commit that reserves, retires, or releases owner turns.
pub(super) const TURN: &str = "store.turn";
/// The action of the commit that closes an operation after a lost reply.
pub(super) const CLOSE: &str = "store.close";
/// The action of each commit of an upgrade: its two writes of the mark record, and the new form of each record.
pub(super) const UPGRADE: &str = "store.upgrade";

/// The most bytes in a record that the driver writes for itself within `limits`. The driver reads its mark record
/// back within `limits`, and the anchors of a restore and of a completion come from journal entries within `limits`,
/// so each of them is at most `limits.bytes`. The replay floor and each outcome record are shorter than any audit
/// record. The audit record of a commit of the driver holds the key of each of at most `limits.dependencies`
/// changes: each key adds at most its bytes and a header of 3 bytes, and the header of the array grows by at most 8.
pub(super) fn bytes_max(limits: Limits) -> usize {
    let id = OperationId::new(&[0; 32]).expect("an identity of 32 bytes is valid");
    // The longest time form: each part of each duration takes its widest CBOR head.
    let now = Reading::new(Duration::MAX, Some(Duration::MAX), ReadingSource::Caller);
    let base = [MARK, REPLAY_FLOOR, INTENT, RESTORE, TURN, CLOSE, UPGRADE]
        .map(|action| audit_record(&proposal(id.clone(), action, now, Limits::default())).len())
        .into_iter()
        .max()
        .unwrap_or(0);
    let keys = limits.dependencies.saturating_mul(Key::BYTES_MAX.saturating_add(3));
    limits.bytes.max(base.saturating_add(8).saturating_add(keys))
}

/// The forms of the records that the store holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Forms {
    /// Each record has a form of the release before this one, so its servers and the servers of this release serve.
    Earlier,
    /// An upgrade began: each new write has a form of this release, and the pages of the upgrade convert the others.
    Mixed,
    /// Each record has a form of this release.
    #[default]
    Current,
}

/// The state of the mark record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    /// The version of the record, or `None` before its first write.
    pub(super) version: Option<AuthorityVersion>,
    /// The forms of the records of the store.
    pub(super) forms: Forms,
    /// The low-water mark of the store state.
    pub(crate) mark: Mark,
    /// The instance of a restore that did not finish. It finishes when the replay floor names the same instance.
    pub(super) restore: Option<Instance>,
    /// The number of this write of the record. After each write, the driver appends a floor entry of
    /// [`Kind::Mark`] with it, so a journal with a higher number shows a store state older than its journal.
    pub(super) written: u64,
    /// The sequences of the consumption entries that a restore still completes.
    pub(super) owed: Vec<Sequence>,
    /// The floor of each counter, for a binding with no journal.
    pub(super) floors: BTreeMap<Kind, u64>,
    /// The instance that the cut-over of an export activated, while the store is closed. Each start refuses until a
    /// reopen or the activation of an import clears it.
    pub(crate) closed: Option<Instance>,
}

/// The key of the mark record.
pub(crate) fn mark_key() -> Key {
    Kind::Mark.key(&[]).expect("a key of one byte is valid")
}

impl State {
    /// The state of the stored mark record within `limits`.
    ///
    /// # Errors
    ///
    /// [`Error::Release`] for the form of a release that this one cannot read, and [`Error::Record`] for no valid form.
    pub(crate) fn read(record: &Record, limits: Limits) -> Result<Self, Error> {
        let value = cbor::decode(&record.data, limits).map_err(|_| Error::Record)?;
        let Value::Array(items) = &value else {
            return Err(Error::Record);
        };
        let (forms, items) = match items.as_slice() {
            [Value::Text(earlier::MARK), items @ ..] => (Forms::Earlier, items),
            [Value::Text(FORM), items @ .., Value::Bool(true)] => (Forms::Current, items),
            [Value::Text(FORM), items @ .., Value::Bool(false)] => (Forms::Mixed, items),
            [Value::Text(form), ..] if *form != FORM => return Err(Error::Release),
            _ => return Err(Error::Record),
        };
        Self::decode(record, forms, items).ok_or(Error::Record)
    }

    /// The state of the items that the record has in each form.
    fn decode(record: &Record, forms: Forms, items: &[Value<'_>]) -> Option<Self> {
        let [
            Value::Unsigned(sequence),
            Value::Bytes(link),
            restore,
            Value::Unsigned(written),
            Value::Array(owed),
            Value::Array(floors),
            closed,
        ] = items
        else {
            return None;
        };
        let instance = |value: &Value<'_>| match value {
            Value::Null => Some(None),
            Value::Unsigned(instance) => Some(Some(Instance(*instance))),
            _ => None,
        };
        let (restore, closed) = (instance(restore)?, instance(closed)?);
        if restore.is_none() && !owed.is_empty() {
            return None;
        }
        let owed = owed
            .iter()
            .map(|item| match item {
                Value::Unsigned(sequence) => Some(Sequence(*sequence)),
                _ => None,
            })
            .collect::<Option<_>>()?;
        let floors = floors
            .iter()
            .map(|item| match item {
                Value::Array(pair) => match pair.as_slice() {
                    [Value::Unsigned(kind), Value::Unsigned(value)] => {
                        let kind = Kind::ALL
                            .into_iter()
                            .find(|candidate| u64::from(*candidate as u8) == *kind)?;
                        Some((kind, *value))
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect::<Option<_>>()?;
        Some(Self {
            version: Some(record.version.clone()),
            forms,
            mark: Mark {
                sequence: Sequence(*sequence),
                link: Link(<[u8; 32]>::try_from(*link).ok()?),
            },
            restore,
            written: *written,
            owed,
            floors,
            closed,
        })
    }

    /// The commit of the action `action` that writes `self` as the next version of the mark record, with the operation
    /// `id` at `now`, or `None` when `limits` admit no dependency, when the form is longer than `limits.bytes`, or when
    /// the stored version is not a version of the driver. `self` takes the new version, so the next write follows this
    /// one.
    pub(super) fn write(&mut self, action: &str, id: OperationId, now: Reading, limits: Limits) -> Option<Proposal> {
        let instance = |value: Option<Instance>| value.map_or(Value::Null, |instance| Value::Unsigned(instance.0));
        let before = self.forms == Forms::Earlier;
        let mut form = vec![
            Value::Text(if before { earlier::MARK } else { FORM }),
            // An operator reads the sequence as the second item, so it stays there in each form.
            Value::Unsigned(self.mark.sequence.0),
            Value::Bytes(&self.mark.link.0),
            instance(self.restore),
            Value::Unsigned(self.written),
            Value::Array(self.owed.iter().map(|sequence| Value::Unsigned(sequence.0)).collect()),
            Value::Array(
                self.floors
                    .iter()
                    .map(|(kind, value)| {
                        Value::Array(vec![Value::Unsigned(u64::from(*kind as u8)), Value::Unsigned(*value)])
                    })
                    .collect(),
            ),
            instance(self.closed),
        ];
        form.extend((!before).then_some(Value::Bool(self.forms == Forms::Current)));
        // The driver reads the record back within `limits`, and `bytes_max` counts on it.
        let data = cbor::encode(&Value::Array(form), limits).ok()?;
        let mut proposal = proposal(id, action, now, limits);
        let version = replace(
            &mut proposal,
            mark_key(),
            self.version.as_ref(),
            data.into_boxed_slice(),
        )?;
        self.version = Some(version);
        Some(proposal)
    }
}

/// A replay floor: the reading and the instance of the start or the restore that set it, and the store instance number
/// that serves. A replay insert in a later instance refuses ([`Insert::admits`](crate::store::Insert::admits)), so no
/// insert lands between a start and the write of its floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Floor {
    /// The estimate of the reading.
    pub(crate) estimate: Duration,
    /// The bound of the reading, or `None` when it is unknown.
    pub(crate) bound: Option<Duration>,
    /// The store instance number of the start that wrote the floor. Only an upgrade names the number of the next start.
    pub(crate) instance: Instance,
    /// The instance that set the reading. No restore came after it, so each decision since then stays valid.
    pub(super) since: Instance,
}

impl Floor {
    /// The floor of the record form `data`, or `None` for another form.
    pub(crate) fn read(data: &[u8]) -> Option<Self> {
        let duration = |value: &Value<'_>| match value {
            Value::Array(parts) => match parts.as_slice() {
                [Value::Unsigned(seconds), Value::Unsigned(nanos)] => Some(Duration::new(
                    *seconds,
                    u32::try_from(*nanos).ok().filter(|&nanos| nanos < 1_000_000_000)?,
                )),
                _ => None,
            },
            _ => None,
        };
        let Ok(Value::Array(items)) = cbor::decode(data, Limits::default()) else {
            return None;
        };
        let [estimate, bound, Value::Unsigned(instance), since @ ..] = items.as_slice() else {
            return None;
        };
        let since = match since {
            [] => instance,
            [Value::Unsigned(since)] => since,
            _ => return None,
        };
        let bound = match bound {
            Value::Null => None,
            bound => Some(duration(bound)?),
        };
        Some(Self {
            estimate: duration(estimate)?,
            bound,
            instance: Instance(*instance),
            since: Instance(*since),
        })
    }

    /// Whether `instance` serves: the floor names it, or an upgrade named the next one, and its start did not take it yet.
    pub(crate) fn serves(&self, instance: Instance) -> bool {
        instance != Instance(0) && (self.instance == instance || self.instance.0 == instance.0.saturating_add(1))
    }

    /// The time after which a value that the floor admits was created: the estimate plus twice the bound. `None` for
    /// an unknown bound, which admits no value.
    pub(crate) fn end(&self) -> Option<Duration> {
        self.estimate.checked_add(self.bound?.checked_mul(2)?)
    }

    /// The record form: the CBOR array `[estimate, bound, instance]`, each time as `[seconds, nanoseconds]` and the bound
    /// `null` when it is unknown. `since` follows when it is another instance.
    pub(super) fn form(&self) -> Box<[u8]> {
        let duration = |duration: Duration| {
            Value::Array(vec![
                Value::Unsigned(duration.as_secs()),
                Value::Unsigned(u64::from(duration.subsec_nanos())),
            ])
        };
        let mut form = vec![
            duration(self.estimate),
            self.bound.map_or(Value::Null, duration),
            Value::Unsigned(self.instance.0),
        ];
        form.extend((self.since != self.instance).then_some(Value::Unsigned(self.since.0)));
        cbor::form(form)
    }

    /// Adds to `proposal` the write of the floor in place of the record at `version`. A replay insert refuses each
    /// signature whose `created` is not later than the reading of the floor plus the skew and twice the bound. `None` as
    /// for [`State::write`].
    pub(super) fn write(&self, proposal: &mut Proposal, version: Option<&AuthorityVersion>) -> Option<()> {
        replace(proposal, floor_key(), version, self.form()).map(|_| ())
    }
}

/// The time after which a value that the replay floor record `data` admits was created ([`Floor::end`]). `None` if the
/// floor has an unknown bound, which admits no value, or no valid form.
pub(crate) fn floor_end(data: &[u8]) -> Option<Duration> {
    Floor::read(data)?.end()
}

/// The audit of the driver's own commit of the action `action` at `now`.
pub(super) fn audit(action: &str, now: Reading) -> Audit {
    let driver = Id::new("rsauthnz", "driver").expect("the driver identifier is valid");
    Audit::of(Principal::Workload(driver), action, now)
}

/// The proposal of the driver's own commit `id` of the action `action` at `now`, with no change yet.
pub(super) fn proposal(id: OperationId, action: &str, now: Reading, limits: Limits) -> Proposal {
    Proposal::new(id, audit(action, now), &Value::Null, limits).expect("a null request has a CBOR encoding")
}

/// Adds to `proposal` the write of `data` at the version after `version` of the record `key` of the driver, and gives
/// that version. The coordinate of a version of the driver is a counter of eight bytes.
fn replace(
    proposal: &mut Proposal,
    key: Key,
    version: Option<&AuthorityVersion>,
    data: Box<[u8]>,
) -> Option<AuthorityVersion> {
    let counter = match version {
        None => 0,
        Some(version) => u64::from_be_bytes(version.coordinate().try_into().ok()?),
    };
    let next = AuthorityVersion::new(owner(), &counter.checked_add(1)?.to_be_bytes()).ok()?;
    proposal.write(key, version, next.clone(), None, data).ok()?;
    Some(next)
}

/// The owner of the versions of the driver's records.
fn owner() -> Id<crate::id::Authority> {
    Id::new("rsauthnz", "driver").expect("the driver identifier is valid")
}

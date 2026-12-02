//! Budgets: the most that the committed operations of one permission of a grant cost in each window of time.
//!
//! The owner sets the budget of a permission in the grant, with its unit, its limit, and its window ([`Budget`]). The
//! route of each operation states its cost ([`Granted::charge`](crate::authz::Granted::charge)), and the commit of the
//! operation charges the record of its window ([`Kind::Budget`]): it reads the record at its version, or its absence,
//! and writes the new sum. So in each window, the committed charges never pass the limit, also with concurrent
//! operations.
//!
//! The windows of a budget start at its issue: the grant issue, or the change that gives the permission its budget, or a
//! new unit or window. A change of the limit or of the threshold keeps the windows and what each one spent.

use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU64;
use core::time::Duration;

use super::{Error, Failure};
use crate::cbor::{self, Value};
use crate::crypto;
use crate::id::{Action, Authority, AuthorityVersion, Id, Resource, Unit};
use crate::limits::Limits;
use crate::store::driver::record;
use crate::store::{self, Kind, READ_KEYS_MAX, Record, Store};
use crate::transition::{self, Change, Dependency, Key, Proposal};

/// The shortest period of a window.
pub const PERIOD_MIN: Duration = Duration::from_secs(60);

/// The first item of the record form of a window, and the domain of its key.
const FORM: &str = "rsauthnz.budget.1";

/// The window of a budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Window {
    /// One window from the issue of the budget to the grant deadline. A change that moves the deadline moves the end of
    /// the window.
    Grant,
    /// Windows of this period, one after the other from the issue of the budget: whole seconds, at least
    /// [`PERIOD_MIN`], and at most the time from the issue of the budget to the grant deadline.
    Period(Duration),
}

impl Window {
    /// The period in whole seconds, or 0 for [`Window::Grant`]. A period is at least [`PERIOD_MIN`], so 0 names no
    /// period.
    pub(crate) const fn seconds(self) -> u64 {
        match self {
            Self::Grant => 0,
            Self::Period(period) => period.as_secs(),
        }
    }

    /// The window of `seconds` ([`Self::seconds`]).
    pub(crate) const fn from_seconds(seconds: u64) -> Self {
        match seconds {
            0 => Self::Grant,
            seconds => Self::Period(Duration::from_secs(seconds)),
        }
    }
}

/// The budget of a permission: the most that its committed operations cost in each window, in the smallest step of
/// its unit.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Budget {
    /// The unit of the limit and of each cost, an identifier of the application, such as `iso4217:EUR`.
    pub unit: Id<Unit>,
    /// The limit of each window, in the smallest step of the unit, such as cents.
    pub limit: NonZeroU64,
    /// The window.
    pub window: Window,
    /// The start of the first window, as the time since the Unix epoch in whole seconds. The issue sets it.
    since: Duration,
}

impl Budget {
    /// The budget of `limit` in `unit` for each window of `window`. The grant issue sets the start of its first window.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn new(unit: Id<Unit>, limit: NonZeroU64, window: Window) -> Self {
        Self {
            unit,
            limit,
            window,
            since: Duration::ZERO,
        }
    }

    /// The start of the first window, as the time since the Unix epoch: the issue of the budget. Zero in a draft.
    #[must_use]
    pub const fn since(&self) -> Duration {
        self.since
    }

    /// Sets the start of the first window.
    pub(crate) const fn start(&mut self, since: Duration) {
        self.since = since;
    }

    /// The start and the end of the window that holds `earliest`, for a grant that ends at `deadline`. A time before
    /// the first window is in the first window.
    pub(crate) fn window(&self, earliest: Duration, deadline: Duration) -> (Duration, Duration) {
        match self.window {
            Window::Grant => (self.since, deadline),
            Window::Period(period) => {
                let seconds = period.as_secs();
                let count = earliest.as_secs().saturating_sub(self.since.as_secs()) / seconds;
                // The start is not after `earliest`, so the product fits.
                let start = self.since + Duration::from_secs(count * seconds);
                (start, start.saturating_add(period))
            }
        }
    }

    /// The key of the record of the window that starts at `start`, of the permission of `action` on `resource` of the
    /// grant at `grant`: [`Kind::Budget`] with the SHA-256 digest of `["rsauthnz.budget.1", grant, resource, action,
    /// unit, window, since]`, then `start` in seconds. The window is its period in seconds, or 0 for the whole grant.
    pub(crate) fn key(&self, grant: &Key, resource: &Id<Resource>, action: &Id<Action>, start: Duration) -> Key {
        let form = Value::Array(vec![
            Value::Text(FORM),
            Value::Bytes(grant.as_bytes()),
            resource.to_cbor(),
            action.to_cbor(),
            self.unit.to_cbor(),
            Value::Unsigned(self.window.seconds()),
            Value::Unsigned(self.since.as_secs()),
        ]);
        let form = cbor::encode(&form, Limits::FORM).expect("the form has no map and no simple value");
        let digest = crypto::sha256(&form);
        Kind::Budget
            .key(&[&digest[..], &start.as_secs().to_be_bytes()].concat())
            .expect("a key of 41 bytes is valid")
    }
}

/// The sum and the number of writes of the window record `record`, or zeros for no record. Each write of the record
/// takes the next number as the coordinate of its version, so a read of a version never matches a later write.
///
/// # Errors
///
/// [`Error::Record`] for a record with no valid form.
pub(crate) fn sum(record: Option<&Record>, limits: Limits) -> Result<(u64, u64), Error> {
    let Some(record) = record else {
        return Ok((0, 0));
    };
    let writes = record.version.coordinate().try_into().map(u64::from_be_bytes);
    let value = cbor::decode(&record.data, limits).map_err(|_| Error::Record)?;
    match (value, writes) {
        (Value::Array(items), Ok(writes)) => match items.as_slice() {
            [Value::Text(FORM), Value::Unsigned(sum)] => Ok((*sum, writes)),
            _ => Err(Error::Record),
        },
        _ => Err(Error::Record),
    }
}

/// The change that writes the sum `sum` to the window record at `key` of `authority` after `writes` writes, which ends
/// at `end`.
pub(crate) fn write(key: Key, authority: &Id<Authority>, writes: u64, sum: u64, end: Duration) -> Change {
    let data = cbor::encode(
        &Value::Array(vec![Value::Text(FORM), Value::Unsigned(sum)]),
        Limits::FORM,
    )
    .expect("the form has no map and no simple value");
    // At the last number, the version is not later than the read, so the proposal refuses the write.
    let next = writes.saturating_add(1);
    Change::Write {
        key,
        version: AuthorityVersion::new(authority.clone(), &next.to_be_bytes()).expect("an 8-byte coordinate is valid"),
        end: Some(end),
        data: data.into_boxed_slice(),
    }
}

/// The read of the record at `key`, or of its absence.
pub(crate) fn read(key: Key, record: Option<&Record>) -> Dependency {
    match record {
        Some(record) => Dependency::Version(key, record.version.clone()),
        None => Dependency::Absent(key),
    }
}

/// The records of `keys`, from one store call for each [`READ_KEYS_MAX`] keys.
pub(crate) async fn records<S: Store>(store: &mut S, keys: &[Key]) -> Result<Vec<Option<Record>>, Failure<S::Error>> {
    let mut records = Vec::with_capacity(keys.len());
    for chunk in keys.chunks(READ_KEYS_MAX) {
        // A short chunk reads its first key again in each free place.
        let keys = core::array::from_fn(|at| chunk.get(at).or_else(|| chunk.first()).expect("a chunk is not empty"));
        let read = store.read_keys::<READ_KEYS_MAX>(keys).await.map_err(Failure::Store)?;
        records.extend(read.into_iter().take(chunk.len()));
    }
    Ok(records)
}

/// The charge of the cost of one operation to the window of its budget, which a scope holds
/// ([`Granted::charge`](crate::authz::Granted::charge)). Its proposal reads the window record and the replay floor, writes
/// the new sum, and ends at the end of the window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Charge {
    pub(crate) unit: Id<Unit>,
    pub(crate) cost: u64,
    reads: [Dependency; 2],
    write: Option<Change>,
    end: Duration,
}

impl Charge {
    /// The charge of `cost` in `unit` to the window of `budget` that holds `earliest`, of the permission of `action` on
    /// `resource` of the grant at `grant` (`version`), which ends at `deadline`.
    ///
    /// # Errors
    ///
    /// [`Error::Unit`], [`Error::Restored`], [`Error::Spent`], and [`Error::Record`] as for
    /// [`Granted::charge`](crate::authz::Granted::charge), and [`Failure::Store`] if the read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the budget, the permission, the grant, the cost, and the time are each one input of one charge"
    )]
    pub(crate) async fn new<S: Store>(
        store: &mut S,
        budget: &Budget,
        (resource, action): (&Id<Resource>, &Id<Action>),
        (grant, version, deadline): (&Key, &AuthorityVersion, Duration),
        unit: &Id<Unit>,
        cost: u64,
        earliest: Duration,
        limits: Limits,
    ) -> Result<Self, Failure<S::Error>> {
        (*unit == budget.unit).ok_or(Error::Unit)?;
        let (start, end) = budget.window(earliest, deadline);
        let key = budget.key(grant, resource, action, start);
        let floor_key = store::floor_key();
        let [record, floor] = store.read_keys([&key, &floor_key]).await.map_err(Failure::Store)?;
        let floor = floor.ok_or(Error::Restored)?;
        let floor_end = record::floor_end(&floor.data).ok_or(Error::Restored)?;
        (start > floor_end).ok_or(Error::Restored)?;
        let (sum, writes) = sum(record.as_ref(), limits)?;
        let sum = sum.checked_add(cost).filter(|&sum| sum <= budget.limit.get());
        let sum = sum.ok_or(Error::Spent)?;
        Ok(Self {
            unit: unit.clone(),
            cost,
            reads: [
                read(key.clone(), record.as_ref()),
                Dependency::Version(floor_key, floor.version),
            ],
            // A cost of zero charges nothing, so it writes nothing.
            write: (cost > 0).then(|| write(key, version.owner(), writes, sum, end)),
            end,
        })
    }

    /// Adds to `proposal` the reads of the window record and of the replay floor, the write of the new sum, the cost of
    /// its audit, and the end of the proposal at the end of the window.
    pub(crate) fn apply(&self, proposal: &mut Proposal) -> Result<(), transition::Error> {
        for read in &self.reads {
            proposal.read(read.clone())?;
        }
        if let Some(write) = &self.write {
            proposal.change(write.clone())?;
        }
        proposal.charge(self.unit.clone(), self.cost);
        proposal.until(self.end);
        Ok(())
    }
}

//! Budgets: the most that the committed operations of one permission of a grant cost in each window of time.
//!
//! The owner sets the budget of a permission in the grant, with its unit, its limit, and its window ([`Budget`]). The
//! route of each operation states its cost ([`Granted::charge`](crate::authz::Granted::charge)), and the commit of the
//! operation charges the record of its window ([`Kind::Budget`]): it reads the record at its version, or its absence,
//! and writes the new sum. So in each window, the committed charges never pass the limit, also with concurrent
//! operations.
//!
//! The windows of a budget start at its issue: the grant issue, or the change that gives the permission its budget, or a
//! new unit or window. A change of the limit or of the threshold keeps the windows and what each one spent. [`alone`]
//! gives the sum of all windows: the most that an agent can do with no approval of its owner.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU64;
use core::time::Duration;

use super::{Approval, Error, Failure, Grant, Permission};
use crate::cbor::{self, Value};
use crate::crypto;
use crate::id::{Action, Authority, AuthorityVersion, Id, Resource, Unit};
use crate::limits::Limits;
use crate::store::driver::record;
use crate::store::{self, Kind, Record, Store};
use crate::transition::{self, Change, Dependency, Key, Proposal};

/// The shortest period of a window. A rest before the grant deadline that is shorter is a part of the last window. So a
/// grant of 30 days has 30 windows of a day, also when the clock that gave its deadline was some seconds ahead.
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
    /// [`PERIOD_MIN`]. The last one ends at the grant deadline.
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

    /// The start and the end of the window that holds `earliest`, and the count of the later windows, for a grant that
    /// ends at `deadline`. A time before the first window is in the first window. The last window ends at the deadline.
    pub(crate) fn window(&self, earliest: Duration, deadline: Duration) -> (Duration, Duration, u64) {
        let Window::Period(period) = self.window else {
            return (self.since, deadline, 0);
        };
        let number = |time: Duration| time.saturating_sub(self.since).as_secs() / period.as_secs();
        let last = number(deadline.saturating_sub(PERIOD_MIN));
        let current = number(earliest).min(last);
        // The start is not after `earliest`, or it is the issue, so the product fits.
        let start = self.since + Duration::from_secs(current * period.as_secs());
        let end = if current < last { start + period } else { deadline };
        (start, end, last - current)
    }

    /// The end of the record of the window that starts at `start`. A change of the deadline can make the window longer,
    /// by less than [`PERIOD_MIN`], so the record stays that much longer.
    fn kept(&self, start: Duration, deadline: Duration) -> Duration {
        match self.window {
            Window::Grant => deadline,
            Window::Period(period) => start.saturating_add(period).saturating_add(PERIOD_MIN),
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
    // At the last number, the version is not later than the read, so the proposal refuses the write.
    let next = writes.saturating_add(1);
    Change::Write {
        key,
        version: AuthorityVersion::new(authority.clone(), &next.to_be_bytes()).expect("an 8-byte coordinate is valid"),
        end: Some(end),
        data: cbor::form([Value::Text(FORM), Value::Unsigned(sum)]),
    }
}

/// The charge of the cost of one operation to each budget that it uses, which a scope holds
/// ([`Granted::charge`](crate::authz::Granted::charge)). Its proposal reads each window record and the replay floor,
/// writes each new sum, and ends at the end of the first window that ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Charge {
    pub(crate) unit: Id<Unit>,
    pub(crate) cost: u64,
    /// The window of each budget, or none for an operation with no budget.
    pub(crate) windows: Vec<Charged>,
    /// The read of the replay floor, for an operation with a budget.
    floor: Option<Dependency>,
    /// The end of the first window that ends, or [`Duration::MAX`] with no budget.
    pub(crate) end: Duration,
}

/// The charge of one window: the key of its record, the read of that record, and the write of the new sum. A cost of zero
/// charges nothing, so it writes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Charged {
    pub(crate) key: Key,
    read: Dependency,
    write: Option<Change>,
}

impl Charge {
    /// The charge of `cost` in `unit` to the window of each of `budgets` that holds `earliest`. A budget comes with the
    /// key of its grant, the grant, and the permission.
    ///
    /// # Errors
    ///
    /// [`Error::Unit`], [`Error::Restored`], [`Error::Spent`], and [`Error::Record`] as for
    /// [`Granted::charge`](crate::authz::Granted::charge), and [`Failure::Store`] if a read fails.
    pub(crate) async fn new<S: Store>(
        store: &mut S,
        budgets: &[(&Key, &Grant, &Permission, &Budget)],
        unit: &Id<Unit>,
        cost: u64,
        earliest: Duration,
        limits: Limits,
    ) -> Result<Self, Failure<S::Error>> {
        let mut charge = Self {
            unit: unit.clone(),
            cost,
            windows: Vec::new(),
            floor: None,
            end: Duration::MAX,
        };
        let (mut keys, mut bounds) = (vec![store::floor_key()], Vec::new());
        for &(key, grant, permission, budget) in budgets {
            (*unit == budget.unit).ok_or(Error::Unit)?;
            let (start, end, _) = budget.window(earliest, grant.deadline);
            keys.push(budget.key(key, &permission.resource, &permission.action, start));
            let kept = budget.kept(start, grant.deadline);
            bounds.push((budget.limit.get(), grant.version.owner(), start, kept));
            charge.end = charge.end.min(end);
        }
        if bounds.is_empty() {
            return Ok(charge);
        }
        let records = store::read_all(store, &keys).await.map_err(Failure::Store)?;
        let mut records = records.into_iter();
        let floor = records.next().flatten().ok_or(Error::Restored)?;
        let floor_end = record::floor_end(&floor.data).ok_or(Error::Restored)?;
        let mut keys = keys.into_iter();
        charge.floor = keys.next().map(|key| Dependency::Version(key, floor.version));
        for ((key, record), (limit, authority, start, kept)) in keys.zip(records).zip(bounds) {
            (start > floor_end).ok_or(Error::Restored)?;
            let (sum, writes) = sum(record.as_ref(), limits)?;
            let sum = sum.checked_add(cost).filter(|&sum| sum <= limit).ok_or(Error::Spent)?;
            charge.windows.push(Charged {
                read: Dependency::of(key.clone(), record.as_ref()),
                write: (cost > 0).then(|| write(key.clone(), authority, writes, sum, kept)),
                key,
            });
        }
        Ok(charge)
    }

    /// Adds to `proposal` the read of each window record and of the replay floor, the write of each new sum, the cost of
    /// its audit, and its end at the end of the first window that ends.
    pub(crate) fn apply(&self, proposal: &mut Proposal) -> Result<(), transition::Error> {
        for Charged { read, write, .. } in &self.windows {
            match write {
                Some(write) => proposal.change(read.clone(), write.clone())?,
                None => proposal.read(read.clone())?,
            }
        }
        self.floor.iter().cloned().try_for_each(|floor| proposal.read(floor))?;
        proposal.charge(self.unit.clone(), self.cost);
        proposal.until(self.end);
        Ok(())
    }
}

/// The most that agents can do with no approval of their owners ([`alone`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Alone {
    /// For each unit, the most that the operations can cost, in the smallest step of the unit.
    pub most: BTreeMap<Id<Unit>, u128>,
    /// The action and the resource of each permission with no limit.
    pub unlimited: BTreeSet<(Id<Action>, Id<Resource>)>,
}

/// The most that the agents of `grants` can do with no approval, from `now` to the deadline of each grant. Each charge
/// is in the commit of its operation, so no agent passes this amount. It has what is left of the window of `now` and
/// each later window of each budget, also of a budget with a threshold, because many small operations reach its limit.
/// A permission whose operations each need an approval gives nothing.
///
/// Give it the grants of one agent, of one owner, or of a site ([`History::grants`](super::History::grants)). A child
/// charges the budgets of the grant of its owner, so the grant of a child adds nothing. A grant with no
/// [`Grant::spent`] counts as one that spent nothing, so the amount is then an upper limit.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
pub fn alone<'g>(grants: impl IntoIterator<Item = &'g Grant>, now: Duration) -> Alone {
    let mut alone = Alone::default();
    let live = |grant: &&Grant| grant.chain.is_empty() && now < grant.deadline;
    for grant in grants.into_iter().filter(live) {
        for permission in &grant.permissions {
            let Permission {
                resource,
                action,
                approval,
                budget,
            } = permission;
            if matches!(approval, Approval::Required | Approval::Above(0)) {
                continue;
            }
            let Some(budget) = budget else {
                alone.unlimited.insert((action.clone(), resource.clone()));
                continue;
            };
            let (start, _, later) = budget.window(now, grant.deadline);
            let current =
                |spent: &&super::Spent| permission.names(&spent.action, &spent.resource) && spent.start == start;
            let spent = grant.spent.iter().find(current).map_or(0, |spent| spent.sum);
            // A change can give a limit under the spent sum.
            let left = u128::from(budget.limit.get().saturating_sub(spent));
            let most = alone.most.entry(budget.unit.clone()).or_default();
            *most = most.saturating_add(left + u128::from(budget.limit.get()) * u128::from(later));
        }
    }
    alone
}

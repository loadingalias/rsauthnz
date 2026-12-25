//! Holds: the budget of an operation whose effect commits in a store of the application, such as the release of a
//! package registry.
//!
//! A hold takes the place of the charge of such an operation ([`Granted::hold`](crate::authz::Granted::hold)). It
//! checks the grant, the policy, any approval, and the budget, as a charge does, and an open hold counts against the
//! budget. The application then checks the deadline of the hold and commits the effect in one transaction of its own
//! store, or it commits a refusal, so that the operation can never commit. Then it settles the hold ([`settle`]): a
//! capture makes the hold a charge, and a void, with the refusal as its evidence, returns its amount. A hold that no one
//! settles stays counted and open.
//!
//! The reply of a hold can be lost, so the application can refuse an operation whose hold the store does not have, or
//! does not have yet. A void then closes the operation identity, as a recovery of the commit driver does
//! (`models/outcome-resolution`), so a late hold of the operation never commits.
//!
//! Only the settlement shows the outcome of the effect. The deadline does not, because the transaction of the
//! application can commit long after it checked the deadline. So the record of a hold ([`Kind::Hold`]) stays until its
//! settlement, also after the window of its budget, and the application settles each hold also after a crash. The record
//! holds the facts that a receipt of the application keeps ([`Hold`]).
//!
//! A revocation, a grant change, or a policy change commits at once, and its acknowledgement ([`Ack`]) waits for the
//! settlement of each open hold that it covers. Each open hold has an index entry under the key of its grant
//! ([`Kind::OpenHold`]), so one range read finds the holds of a grant, of an owner, or of the site. A hold of a child also
//! counts in the budget of each ancestor that has one, and it has an index entry under the grant of each ancestor, so
//! the acknowledgement of the end of an ancestor waits for it.

use alloc::boxed::Box;
use alloc::vec;
use core::time::Duration;

use alloc::vec::Vec;

use super::{Error, Failure, budget};
use crate::cbor::{self, Value};
use crate::id::{Agent, AuthorityVersion, Human, Id, Principal, Unit};
use crate::limits::Limits;
use crate::store::driver::{Stamp, record};
use crate::store::{self, Kind, Record, Store};
use crate::time::Reading;
use crate::transition::{Audit, CLOSED, Dependency, Key, OperationId, Proposal, VOIDED};

/// The deadline of a hold when the application states none.
pub const DEADLINE_DEFAULT: Duration = Duration::from_secs(60);

/// The longest deadline of a hold: the longest lifetime of a session assertion. Later than this after a revocation, the
/// application starts no effect of an open hold.
pub const DEADLINE_MAX: Duration = Duration::from_secs(300);

/// The most holds that one [`Ack::Pending`] names: one range page.
pub const PENDING_MAX: usize = 64;

const PENDING: core::num::NonZeroUsize = core::num::NonZeroUsize::new(PENDING_MAX).expect("a page holds a hold");

/// The most range pages that one acknowledgement reads. A page can hold only holds that the change does not cover, such
/// as the holds of the current policy version.
const PAGES_MAX: usize = 64;

/// The most bytes of the reference of a [`Refusal`].
pub const REFUSAL_BYTES_MAX: usize = 256;

/// The first item of the record form of a hold, and the domain of its key.
const FORM: &str = "rsauthnz.hold.3";

/// The settlement of a hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Settlement {
    /// The hold counts against the budget, and the application has not settled it.
    Open,
    /// The application committed the effect, and the hold is a charge.
    Captured,
    /// The application committed a refusal, so the hold counts nothing.
    Voided,
}

impl Settlement {
    const fn number(self) -> u64 {
        match self {
            Self::Open => 0,
            Self::Captured => 1,
            Self::Voided => 2,
        }
    }

    const fn from_number(number: u64) -> Option<Self> {
        match number {
            0 => Some(Self::Open),
            1 => Some(Self::Captured),
            2 => Some(Self::Voided),
            _ => None,
        }
    }
}

/// The evidence of a void: the statement of the application that it committed the refusal of the operation, so the
/// operation can never commit. The reference names that refusal in the store of the application, such as the key of its
/// outcome record. The request binding of the void covers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal(Box<[u8]>);

impl Refusal {
    /// The refusal that `reference` names.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Refusal`] for no bytes or more than [`REFUSAL_BYTES_MAX`] bytes: a void with no evidence refuses.
    pub fn new(reference: &[u8]) -> Result<Self, Error> {
        (1..=REFUSAL_BYTES_MAX)
            .contains(&reference.len())
            .then(|| Self(reference.into()))
            .ok_or(Error::Refusal)
    }

    /// The reference.
    #[must_use]
    pub fn reference(&self) -> &[u8] {
        &self.0
    }
}

/// A hold of the budget of one operation: the facts that a receipt of the application keeps, and the settlement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hold {
    /// The operation identity, which the application chose.
    pub operation: OperationId,
    /// The agent of the operation.
    pub agent: Id<Agent>,
    /// The human owner of the agent.
    pub owner: Id<Human>,
    /// The revision of the grant that the hold checked.
    pub revision: Stamp,
    /// The version of the policy of the owner that the grant binds.
    pub policy: AuthorityVersion,
    /// The human who approved the exact operation, or `None` for an operation with no approval.
    pub approver: Option<Id<Human>>,
    /// The unit of the budget.
    pub unit: Id<Unit>,
    /// The amount, in the smallest step of the unit.
    pub amount: u64,
    /// The deadline, as the time since the Unix epoch in whole seconds. The transaction of the effect checks it by the
    /// clock of the store of the application, with its bound.
    pub deadline: Duration,
    /// The settlement.
    pub settlement: Settlement,
}

impl Hold {
    /// The CBOR form of the hold, in its record and in the answer to a backend: `[operation, agent, owner, revision,
    /// policy, approver or null, unit, amount, deadline, settlement]`. The deadline is in seconds, and the settlement is
    /// 0 for open, 1 for captured, and 2 for voided.
    #[must_use]
    pub fn to_cbor(&self) -> Value<'_> {
        Value::Array(vec![
            Value::Bytes(self.operation.as_bytes()),
            self.agent.to_cbor(),
            self.owner.to_cbor(),
            self.revision.to_cbor(),
            self.policy.to_cbor(),
            self.approver.as_ref().map_or(Value::Null, Id::to_cbor),
            self.unit.to_cbor(),
            Value::Unsigned(self.amount),
            Value::Unsigned(self.deadline.as_secs()),
            Value::Unsigned(self.settlement.number()),
        ])
    }

    /// Reads the CBOR form of a hold ([`Self::to_cbor`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for another form.
    pub fn from_cbor(value: &Value<'_>) -> Result<Self, Error> {
        let Value::Array(items) = value else {
            return Err(Error::Record);
        };
        let [
            Value::Bytes(operation),
            agent,
            owner,
            revision,
            policy,
            approver,
            unit,
            Value::Unsigned(amount),
            Value::Unsigned(deadline),
            Value::Unsigned(settlement),
        ] = items.as_slice()
        else {
            return Err(Error::Record);
        };
        Ok(Self {
            operation: OperationId::new(operation).map_err(|_| Error::Record)?,
            agent: id(agent)?,
            owner: id(owner)?,
            revision: Stamp::from_cbor(revision).ok_or(Error::Record)?,
            policy: AuthorityVersion::from_cbor(policy).map_err(|_| Error::Record)?,
            approver: match approver {
                Value::Null => None,
                approver => Some(id(approver)?),
            },
            unit: id(unit)?,
            amount: *amount,
            deadline: Duration::from_secs(*deadline),
            settlement: Settlement::from_number(*settlement).ok_or(Error::Record)?,
        })
    }
}

/// The record of a hold, and where its grant and each grant of its chain are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) hold: Hold,
    /// The grant that the hold checked.
    own: Counted,
    /// The grant of each ancestor of a child.
    ancestors: Vec<Counted>,
}

/// A grant that a hold counts in: the key of its record, which is the prefix of an index entry of the hold, its
/// revision, and the key of the record of the window of its budget, or `None` for no budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Counted {
    pub(crate) grant: Key,
    pub(crate) revision: Stamp,
    pub(crate) window: Option<Key>,
}

/// The key of the record of the hold of `operation`: [`Kind::Hold`] with the SHA-256 digest of
/// `["rsauthnz.hold.3", operation]`.
pub(crate) fn key(operation: &OperationId) -> Key {
    Kind::Hold.form_key([Value::Text(FORM), Value::Bytes(operation.as_bytes())])
}

impl Held {
    /// The hold `hold`, which counts in its grant `own` and in the grant of each ancestor of `ancestors`.
    pub(crate) const fn new(hold: Hold, own: Counted, ancestors: Vec<Counted>) -> Self {
        Self { hold, own, ancestors }
    }

    /// Each grant that the hold counts in: its own first.
    fn links(&self) -> impl Iterator<Item = &Counted> {
        core::iter::once(&self.own).chain(&self.ancestors)
    }

    /// The revision of the grant at `grant` that the hold checked, or `None` when the hold does not count in it.
    pub(crate) fn revision(&self, grant: &Key) -> Option<Stamp> {
        Some(self.links().find(|link| link.grant == *grant)?.revision)
    }

    /// The key of the index entry of the hold under the grant at `grant`: [`Kind::OpenHold`] with the key of the grant
    /// and the key of the hold, each without its kind.
    fn entry(&self, grant: &Key) -> Key {
        let id = [&grant.as_bytes()[1..], &key(&self.hold.operation).as_bytes()[1..]].concat();
        Kind::OpenHold.key(&id).expect("a key of 65 bytes is valid")
    }

    /// The keys of the index entries of the hold: one under each grant that it counts in.
    fn entries(&self) -> impl Iterator<Item = Key> + '_ {
        self.links().map(|link| self.entry(&link.grant))
    }

    /// Adds the record of the open hold and its index entries to `proposal`: each is new, and has no end before the
    /// settlement.
    pub(crate) fn open(&self, proposal: &mut Proposal, version: AuthorityVersion) -> Result<(), Error> {
        let data = self.data();
        for key in core::iter::once(key(&self.hold.operation)).chain(self.entries()) {
            proposal.write(key, None, version.clone(), None, data.clone())?;
        }
        Ok(())
    }

    /// The record form: `["rsauthnz.hold.3", hold, grant, window or null, ancestors]`. The ancestors of the hold of a
    /// child are `[[grant, revision, window or null], ...]`.
    fn data(&self) -> Box<[u8]> {
        let ancestors = self.ancestors.iter().map(|link| {
            Value::Array(vec![
                Value::Bytes(link.grant.as_bytes()),
                link.revision.to_cbor(),
                window_form(link.window.as_ref()),
            ])
        });
        cbor::form([
            Value::Text(FORM),
            self.hold.to_cbor(),
            Value::Bytes(self.own.grant.as_bytes()),
            window_form(self.own.window.as_ref()),
            Value::Array(ancestors.collect()),
        ])
    }

    /// The hold in `record`: the record of a hold, or its index entry.
    fn read(record: &Record, limits: Limits) -> Result<Self, Error> {
        let value = cbor::decode(&record.data, limits).map_err(|_| Error::Record)?;
        let Value::Array(items) = value else {
            return Err(Error::Record);
        };
        let [
            Value::Text(FORM),
            hold,
            Value::Bytes(grant),
            window,
            Value::Array(ancestors),
        ] = items.as_slice()
        else {
            return Err(Error::Record);
        };
        let hold = Hold::from_cbor(hold)?;
        let own = Counted {
            grant: Key::new(grant).map_err(|_| Error::Record)?,
            revision: hold.revision,
            window: window_parse(window)?,
        };
        let ancestors = ancestors.iter().map(|link| {
            let Value::Array(link) = link else {
                return Err(Error::Record);
            };
            let [Value::Bytes(grant), revision, key] = link.as_slice() else {
                return Err(Error::Record);
            };
            Ok(Counted {
                grant: Key::new(grant).map_err(|_| Error::Record)?,
                revision: Stamp::from_cbor(revision).ok_or(Error::Record)?,
                window: window_parse(key)?,
            })
        });
        let ancestors = ancestors.collect::<Result<_, _>>()?;
        Ok(Self { hold, own, ancestors })
    }
}

/// The form of the key of a window record, or null for no budget.
fn window_form(window: Option<&Key>) -> Value<'_> {
    window.map_or(Value::Null, |key| Value::Bytes(key.as_bytes()))
}

/// The key of the window record of the form `value`, or `None` for null.
fn window_parse(value: &Value<'_>) -> Result<Option<Key>, Error> {
    match value {
        Value::Null => Ok(None),
        Value::Bytes(key) => Key::new(key).map(Some).map_err(|_| Error::Record),
        _ => Err(Error::Record),
    }
}

/// The identifier of the record form `value`.
fn id<K: crate::id::Kind>(value: &Value<'_>) -> Result<Id<K>, Error> {
    Id::from_cbor(value).map_err(|_| Error::Record)
}

/// The version of the record of a hold after `writes` writes: the coordinate counts the writes, as the record of a
/// window does.
pub(crate) fn version(owner: &AuthorityVersion, writes: u64) -> AuthorityVersion {
    AuthorityVersion::new(owner.owner().clone(), &writes.to_be_bytes()).expect("an 8-byte coordinate is valid")
}

/// The hold of `operation`, or `None` when the store holds none: no hold was taken, its record ended after its
/// settlement, or a restore lost it.
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). One read.
///
/// # Errors
///
/// [`Error::Record`] for a record with no valid form, and [`Failure::Store`] if the read fails.
pub async fn read<S: Store>(
    store: &mut S,
    operation: &OperationId,
    limits: Limits,
) -> Result<Option<Hold>, Failure<S::Error>> {
    let [record] = store.read_keys([&key(operation)]).await.map_err(Failure::Store)?;
    match record {
        Some(record) => Ok(Some(Held::read(&record, limits)?.hold)),
        None => Ok(None),
    }
}

/// How the application settles a hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settle {
    /// The application committed the effect: the hold becomes a charge.
    Capture,
    /// The application committed this refusal: the void returns the amount.
    Void(Refusal),
}

/// The settlement of the hold of `operation` by `actor`, the application: a capture, or a void with its refusal.
///
/// A void of an operation with no hold closes the operation identity, so a later hold of it refuses with
/// [`transition::Error::Voided`](crate::transition::Error::Voided). The settled record and the closure last for the
/// outcome retention of the store, and at least for [`DEADLINE_MAX`], the longest time that a copy of the hold can still
/// commit.
///
/// The proposal reads the record of the hold at its version, writes its settlement, and ends its index entry. A void also
/// reads the record of the window at its version, or its absence, and writes the sum less the amount, so a void and a
/// charge of the window conflict. The audit names `actor`, and its request is `[operation, reference]`, with the reference
/// of the refusal of a void: the operation links it to the audit of the hold, which names the agent and the owner.
///
/// It gives the hold after the settlement, or `None` after a void of no hold, and the proposal to commit on a driver.
/// After a settlement of the same kind that committed before, it gives the same hold and no proposal, so nothing commits
/// again. A settlement of the other kind refuses.
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). Two reads.
///
/// # Errors
///
/// [`Error::NoHold`] for a capture when the store holds no hold of the operation, and for a void when another operation
/// has the identity. [`Error::Settled`] after a settlement of the other kind, [`Error::Record`] for a record with no
/// valid form, [`Error::Transition`] for an actor that is an agent, [`Error::Time`] if `now` has no bound, and
/// [`Failure::Store`] if a read fails.
pub async fn settle<S: Store>(
    store: &mut S,
    operation: &OperationId,
    settle: Settle,
    actor: Principal,
    now: Reading,
    limits: Limits,
) -> Result<(Option<Hold>, Option<Proposal>), Failure<S::Error>> {
    let key = key(operation);
    // The hold and its outcome commit together, so one read of both shows whether a hold committed.
    let [record, outcome] = store
        .read_keys([&key, &store::outcome_key(operation)])
        .await
        .map_err(Failure::Store)?;
    let (settlement, action, reference) = match &settle {
        Settle::Capture => (Settlement::Captured, "hold.capture", Value::Null),
        Settle::Void(refusal) => (Settlement::Voided, "hold.void", Value::Bytes(refusal.reference())),
    };
    let request = Value::Array(vec![Value::Bytes(operation.as_bytes()), reference]);
    let audit = Audit::of(actor, action, now);
    let mut proposal = Proposal::new(settlement_id(operation, action), audit, &request, limits)?;
    let retention = store.declaration().retention.outcome.max(DEADLINE_MAX);
    let end = Some(now.latest()?.saturating_add(retention));
    let Some(record) = record else {
        return match outcome {
            _ if settlement == Settlement::Captured => Err(Error::NoHold.into()),
            None => {
                proposal.close(operation, VOIDED, end);
                Ok((None, Some(proposal)))
            }
            // An earlier void, or a recovery after a lost reply, closed the operation.
            Some(outcome) if *outcome.data == VOIDED || *outcome.data == CLOSED => Ok((None, None)),
            Some(_) => Err(Error::NoHold.into()),
        };
    };
    let held = Held::read(&record, limits)?;
    match held.hold.settlement {
        Settlement::Open => {}
        done if done == settlement => return Ok((Some(held.hold), None)),
        _ => return Err(Error::Settled.into()),
    }
    let writes = writes(&record)?;
    let mut hold = held.hold.clone();
    hold.settlement = settlement;
    let settled = Held::new(hold.clone(), held.own.clone(), held.ancestors.clone());
    proposal.write(
        key,
        Some(&record.version),
        version(&record.version, writes.saturating_add(1)),
        end,
        settled.data(),
    )?;
    let entries: Vec<Key> = held.entries().collect();
    let windows: Vec<Key> = held.links().filter_map(|link| link.window.clone()).collect();
    let keys: Vec<&Key> = entries.iter().chain(&windows).collect();
    let records = store::read_many(store, &keys).await.map_err(Failure::Store)?;
    let (entry_records, window_records) = records.split_at(entries.len());
    for (entry_key, entry) in entries.into_iter().zip(entry_records) {
        proposal.end(entry_key, entry.as_ref().ok_or(Error::Record)?.version.clone())?;
    }
    if let Settle::Void(_) = settle {
        for (key, window) in windows.into_iter().zip(window_records) {
            // The record of a window goes after its end, and a restore can lose it. Then each charge of the window
            // refuses, so nothing is left to return.
            let Some(window) = window else {
                proposal.read(Dependency::Absent(key))?;
                continue;
            };
            let (sum, writes) = budget::sum(Some(window), limits)?;
            let end = window.end.ok_or(Error::Record)?;
            let returned = sum.saturating_sub(hold.amount);
            let write = budget::write(key.clone(), window.version.owner(), writes, returned, end);
            proposal.change(Dependency::Version(key, window.version.clone()), write)?;
        }
    }
    Ok((Some(hold), Some(proposal)))
}

/// The number of writes of a hold record: the coordinate of its version.
fn writes(record: &Record) -> Result<u64, Error> {
    let coordinate: [u8; 8] = record.version.coordinate().try_into().map_err(|_| Error::Record)?;
    Ok(u64::from_be_bytes(coordinate))
}

/// The identity of the settlement `action` of the hold of `operation`: the SHA-256 digest of `["rsauthnz.hold.3",
/// action, operation]`. A repeated settlement has the same identity, so the store answers it from its outcome record.
fn settlement_id(operation: &OperationId, action: &str) -> OperationId {
    OperationId::of([
        Value::Text(FORM),
        Value::Text(action),
        Value::Bytes(operation.as_bytes()),
    ])
}

/// The acknowledgement of a revocation, a grant change, or a policy change that open holds can follow. It reads the
/// replay floor and the open holds, in pages of [`PENDING_MAX`] until one gives a covered hold, and at most 64 pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ack {
    /// No covered effect can commit any more: the application settled each covered hold.
    Done,
    /// A covered effect can still commit, until the application settles each covered hold. Show `holds`, with their
    /// operations and deadlines, and look up again.
    Pending {
        /// At most [`PENDING_MAX`] open holds that the change covers.
        holds: Vec<Hold>,
        /// The latest deadline of the covered holds, as the time since the Unix epoch: the application starts no covered
        /// effect after it. It promises no end of the wait, because an effect that started before it can still commit. It
        /// is [`DEADLINE_MAX`] after the end of the replay floor when a restore can have lost the record of a hold, and
        /// after `now` when the read can leave holds unnamed.
        until: Duration,
    },
}

/// The prefix of the index entries of the open holds of the grant key, or of the owner locator, `id`: a key of a
/// grant, or its first 17 bytes, without its kind. With no bytes, of the site.
pub(crate) fn prefix(id: &[u8]) -> Key {
    store::prefix(Kind::OpenHold, id)
}

/// The acknowledgement at `now` of a change that covers each open hold of `prefix` that `covers` selects: an open hold
/// of a grant of the prefix, or of a child of one. The change committed before, so no covered hold opens during the read.
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of [`Ack`].
///
/// # Errors
///
/// [`Error::Record`] for a record with no valid form, [`Error::Time`] if `now` has no bound, and [`Failure::Store`] if
/// a read fails.
pub(crate) async fn ack<S: Store>(
    store: &mut S,
    prefix: &Key,
    covers: impl Fn(&Held) -> bool,
    now: Reading,
    limits: Limits,
) -> Result<Ack, Failure<S::Error>> {
    let (earliest, latest) = (now.earliest()?, now.latest()?);
    let (mut holds, mut after, mut more) = (Vec::<Hold>::new(), None, true);
    for _ in 0..PAGES_MAX {
        let entries = store
            .range(prefix, after.as_ref(), PENDING)
            .await
            .map_err(Failure::Store)?;
        for (_, entry) in &entries {
            let held = Held::read(entry, limits)?;
            // A hold of a child has an entry under each grant of its chain, so a range can hold it twice.
            if covers(&held) && !holds.iter().any(|hold| hold.operation == held.hold.operation) {
                holds.push(held.hold);
            }
        }
        more = entries.len() == PENDING_MAX;
        after = entries.into_iter().next_back().map(|(key, _)| key);
        if !more || !holds.is_empty() {
            break;
        }
    }
    let [floor] = store.read_keys([&store::floor_key()]).await.map_err(Failure::Store)?;
    // A restore can have lost the record of a hold, so each one that it can have lost passes its deadline first. A floor
    // with no known bound admits no value, so it waits as unnamed holds do.
    let floor = floor.map(|floor| {
        record::floor_end(&floor.data)
            .unwrap_or(latest)
            .saturating_add(DEADLINE_MAX)
    });
    let unnamed = more.then_some(latest.saturating_add(DEADLINE_MAX));
    let until = holds
        .iter()
        .map(|hold| hold.deadline)
        .chain(floor.filter(|until| *until > earliest))
        .chain(unnamed)
        .max();
    Ok(until.map_or(Ack::Done, |until| Ack::Pending { holds, until }))
}

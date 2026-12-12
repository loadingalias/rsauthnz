//! Holds: the budget of an operation whose effect commits in a store of the application, such as the release of a
//! package registry.
//!
//! A hold takes the place of the charge of such an operation ([`Granted::hold`](crate::authz::Granted::hold)). It
//! checks the grant, the policy, any approval, and the budget, as a charge does, and an open hold counts against the
//! budget. The application then commits the effect in its own store before the deadline of the hold, or it commits a
//! refusal, so that the operation can never commit. Then it settles the hold ([`settle`]): a capture makes the hold a
//! charge, and a void, with the refusal as its evidence, returns its amount. A hold that no one settles stays counted.
//!
//! The deadline fences only the commit of the application. A capture or a void settles the hold at each time while
//! its record lives, which is as long as the window of its budget: a settlement after a crash captures the hold of an
//! effect that committed before the deadline. The record of a hold ([`Kind::Hold`]) holds the facts that a receipt of
//! the application keeps ([`Hold`]).

use alloc::boxed::Box;
use alloc::vec;
use core::time::Duration;

use super::{Error, Failure, budget};
use crate::cbor::{self, Value};
use crate::crypto;
use crate::id::{Action, Agent, AuthorityVersion, Human, Id, Principal, Unit};
use crate::limits::Limits;
use crate::store::{Kind, Record, Store};
use crate::time::Reading;
use crate::transition::{Audit, Change, Dependency, Key, OperationId, Proposal};

/// The deadline of a hold when the application states none.
pub const DEADLINE_DEFAULT: Duration = Duration::from_secs(60);

/// The longest deadline of a hold: the longest lifetime of a session assertion, so a revocation that waits for the
/// holds that it affects waits at most this long.
pub const DEADLINE_MAX: Duration = Duration::from_secs(300);

/// The most bytes of the reference of a [`Refusal`].
pub const REFUSAL_BYTES_MAX: usize = 256;

/// The first item of the record form of a hold, and the domain of its key.
const FORM: &str = "rsauthnz.hold.1";

/// The settlement of a hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Settlement {
    /// The hold counts against the budget, and the application has not settled it.
    Open,
    /// The application committed the effect, and the hold is a charge.
    Captured,
    /// The application committed a refusal, and the void returned the amount.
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
/// outcome record. The audit of the void keeps it.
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
    pub revision: u64,
    /// The version of the policy of the owner that the grant binds.
    pub policy: AuthorityVersion,
    /// The human who approved the exact operation, or `None` for an operation with no approval.
    pub approver: Option<Id<Human>>,
    /// The unit of the budget.
    pub unit: Id<Unit>,
    /// The amount, in the smallest step of the unit.
    pub amount: u64,
    /// The deadline, as the time since the Unix epoch in whole seconds: commit the effect only before it, by the clock
    /// of the store of the application, with its bound.
    pub deadline: Duration,
    /// The settlement.
    pub settlement: Settlement,
}

/// The record of a hold, and where its window record is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) hold: Hold,
    /// The key of the record of the window of the budget that the hold counts in.
    window: Key,
}

/// The key of the record of the hold of `operation`: [`Kind::Hold`] with the SHA-256 digest of
/// `["rsauthnz.hold.1", operation]`.
pub(crate) fn key(operation: &OperationId) -> Key {
    let form = Value::Array(vec![Value::Text(FORM), Value::Bytes(operation.as_bytes())]);
    let form = cbor::encode(&form, Limits::FORM).expect("the form has no map and no simple value");
    Kind::Hold
        .key(&crypto::sha256(&form))
        .expect("a key of 33 bytes is valid")
}

impl Held {
    pub(crate) const fn new(hold: Hold, window: Key) -> Self {
        Self { hold, window }
    }

    /// The record form: `["rsauthnz.hold.1", settlement, window, agent, owner, revision, policy owner, policy
    /// coordinate, approver or null, unit, amount, deadline]`.
    pub(crate) fn data(&self) -> Box<[u8]> {
        let hold = &self.hold;
        let form = Value::Array(vec![
            Value::Text(FORM),
            Value::Unsigned(hold.settlement.number()),
            Value::Bytes(self.window.as_bytes()),
            hold.agent.to_cbor(),
            hold.owner.to_cbor(),
            Value::Unsigned(hold.revision),
            hold.policy.owner().to_cbor(),
            Value::Bytes(hold.policy.coordinate()),
            hold.approver.as_ref().map_or(Value::Null, Id::to_cbor),
            hold.unit.to_cbor(),
            Value::Unsigned(hold.amount),
            Value::Unsigned(hold.deadline.as_secs()),
        ]);
        cbor::encode(&form, Limits::FORM)
            .expect("the form has no map and no simple value")
            .into_boxed_slice()
    }

    /// The hold of `operation` in `record`.
    fn read(operation: &OperationId, record: &Record, limits: Limits) -> Result<Self, Error> {
        let value = cbor::decode(&record.data, limits).map_err(|_| Error::Record)?;
        let Value::Array(items) = value else {
            return Err(Error::Record);
        };
        let [
            Value::Text(FORM),
            Value::Unsigned(settlement),
            Value::Bytes(window),
            agent,
            owner,
            Value::Unsigned(revision),
            policy_owner,
            Value::Bytes(coordinate),
            approver,
            unit,
            Value::Unsigned(amount),
            Value::Unsigned(deadline),
        ] = items.as_slice()
        else {
            return Err(Error::Record);
        };
        let approver = match approver {
            Value::Null => None,
            approver => Some(id(approver)?),
        };
        let hold = Hold {
            operation: operation.clone(),
            agent: id(agent)?,
            owner: id(owner)?,
            revision: *revision,
            policy: AuthorityVersion::new(id(policy_owner)?, coordinate).map_err(|_| Error::Record)?,
            approver,
            unit: id(unit)?,
            amount: *amount,
            deadline: Duration::from_secs(*deadline),
            settlement: Settlement::from_number(*settlement).ok_or(Error::Record)?,
        };
        Ok(Self {
            hold,
            window: Key::new(window).map_err(|_| Error::Record)?,
        })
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

/// The hold of `operation`, or `None` when the store holds none: no hold was taken, or its window ended.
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
        Some(record) => Ok(Some(Held::read(operation, &record, limits)?.hold)),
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
/// The proposal reads the record of the hold at its version, writes its settlement, and ends at the end of the record,
/// so a settlement after the end of the window refuses. A void also reads the record of the window at its version, or
/// its absence, and writes the sum less the amount, so a void and a charge of the window conflict. The audit names
/// `actor`, and its request is `[operation, reference]`, with the reference of the refusal of a void: the operation
/// links it to the audit of the hold, which names the agent and the owner.
///
/// It gives the hold after the settlement, and the proposal to commit on a driver. After a settlement of the same kind
/// that committed before, it gives the hold as it is and no proposal, so nothing commits again. A settlement of the
/// other kind refuses.
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). One read, and one more for a void.
///
/// # Errors
///
/// [`Error::NoHold`] when the store holds no hold of the operation, [`Error::Settled`] after a settlement of the other
/// kind, [`Error::Record`] for a record with no valid form, [`Error::Transition`] for an actor that is an agent, and
/// [`Failure::Store`] if a read fails.
pub async fn settle<S: Store>(
    store: &mut S,
    operation: &OperationId,
    settle: Settle,
    actor: Principal,
    now: Reading,
    limits: Limits,
) -> Result<(Hold, Option<Proposal>), Failure<S::Error>> {
    let key = key(operation);
    let [record] = store.read_keys([&key]).await.map_err(Failure::Store)?;
    let record = record.ok_or(Error::NoHold)?;
    let held = Held::read(operation, &record, limits)?;
    let (settlement, action) = match &settle {
        Settle::Capture => (Settlement::Captured, "hold.capture"),
        Settle::Void(_) => (Settlement::Voided, "hold.void"),
    };
    match held.hold.settlement {
        Settlement::Open => {}
        done if done == settlement => return Ok((held.hold, None)),
        _ => return Err(Error::Settled.into()),
    }
    let end = record.end.ok_or(Error::Record)?;
    let reference = match &settle {
        Settle::Capture => Value::Null,
        Settle::Void(refusal) => Value::Bytes(refusal.reference()),
    };
    let request = Value::Array(vec![Value::Bytes(operation.as_bytes()), reference]);
    let id = settlement_id(operation, action);
    let audit = Audit {
        actor,
        action: Id::<Action>::new("rsauthnz", action).expect("a valid identifier"),
        time: now,
    };
    let mut proposal = Proposal::new(id, audit, &request, limits).map_err(Error::Transition)?;
    proposal
        .read(Dependency::Version(key.clone(), record.version.clone()))
        .map_err(Error::Transition)?;
    let writes = writes(&record)?;
    let mut hold = held.hold.clone();
    hold.settlement = settlement;
    let settled = Held::new(hold.clone(), held.window.clone());
    proposal
        .change(Change::Write {
            key,
            version: version(&record.version, writes.saturating_add(1)),
            end: Some(end),
            data: settled.data(),
        })
        .map_err(Error::Transition)?;
    if let Settle::Void(_) = settle {
        let [window] = store.read_keys([&held.window]).await.map_err(Failure::Store)?;
        proposal
            .read(budget::read(held.window.clone(), window.as_ref()))
            .map_err(Error::Transition)?;
        // A window record that a restore lost gives nothing to return: the replay floor refuses each charge of the window.
        if let Some(window) = window {
            let (sum, writes) = budget::sum(Some(&window), limits)?;
            let end = window.end.ok_or(Error::Record)?;
            let returned = sum.saturating_sub(hold.amount);
            let write = budget::write(held.window.clone(), window.version.owner(), writes, returned, end);
            proposal.change(write).map_err(Error::Transition)?;
        }
    }
    proposal.until(end);
    Ok((hold, Some(proposal)))
}

/// The number of writes of a hold record: the coordinate of its version.
fn writes(record: &Record) -> Result<u64, Error> {
    let coordinate: [u8; 8] = record.version.coordinate().try_into().map_err(|_| Error::Record)?;
    Ok(u64::from_be_bytes(coordinate))
}

/// The identity of the settlement `action` of the hold of `operation`: the SHA-256 digest of `["rsauthnz.hold.1",
/// action, operation]`. A repeated settlement has the same identity, so the store answers it from its outcome record.
fn settlement_id(operation: &OperationId, action: &str) -> OperationId {
    let form = Value::Array(vec![
        Value::Text(FORM),
        Value::Text(action),
        Value::Bytes(operation.as_bytes()),
    ]);
    let form = cbor::encode(&form, Limits::FORM).expect("the form has no map and no simple value");
    OperationId::new(&crypto::sha256(&form)).expect("an identity of 32 bytes is valid")
}

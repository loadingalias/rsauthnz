//! Transition proposals: the change of authority that one verified request asks for, and its outcome.
//!
//! The core decides a transition with a pure function. Its inputs are a bounded request, verified evidence, the
//! current policy, and the current state that the decision reads. Its result is a [`Proposal`]: the dependencies
//! that the decision read, the state changes, the audit, the effect intents, and a prepared artifact. Only the
//! storage binding of the application accepts a proposal. It checks each dependency and commits the changes, the
//! audit, the intents, and the outcome record in one atomic commit. The [`Outcome`] is an accepted receipt, a
//! conflict, a refusal, or unknown.
//!
//! A proposal names each read of its decision with [`Proposal::read`]: a policy version, a record version, or the
//! absence of a record. A uniqueness condition is the absence of a record under a unique key. A change
//! ([`Proposal::write`], [`Proposal::end`]) names the version that the decision read, so the commit refuses when a
//! concurrent commit changed that record first.
//!
//! An operation has a stable identity, which the client chooses or which an existing ceremony or grant identity
//! supplies. Its request binding is a digest of the actor, the action, and the request. A second submission of the
//! same request under the same identity gets the outcome of the first, and a different request refuses
//! with [`Error::Reuse`]. A lost response is an [`Outcome::Unknown`]. Its recovery is a lookup of the same
//! identity, never a new operation.
//!
//! ```
//! use core::time::Duration;
//!
//! use rsauthnz::cbor::Value;
//! use rsauthnz::id::{Authority, AuthorityVersion, Human, Id, Principal};
//! use rsauthnz::limits::Limits;
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz::transition::{Audit, Key, OperationId, Proposal};
//!
//! let owner: Id<Authority> = Id::new("acme", "auth")?;
//! let version = |n: u64| AuthorityVersion::new(owner.clone(), &n.to_be_bytes());
//! let audit = Audit {
//!     actor: Principal::Human(Id::<Human>::new("acme", "u-17")?),
//!     action: Id::new("acme.auth", "credential.enroll")?,
//!     time: Reading::new(Duration::from_secs(1_000), Some(Duration::from_secs(1)), ReadingSource::Caller),
//! };
//! let invitation = Key::new(b"invitation/i-9")?;
//! let credential = Key::new(b"credential/c-4")?;
//! let request = Value::Array(vec![Value::Bytes(b"i-9"), Value::Bytes(b"c-4")]);
//!
//! // The decision read the invitation at version 3 and no credential. It consumes the one and creates the other.
//! let mut proposal = Proposal::new(OperationId::new(b"op-1")?, audit, &request, Limits::default())?;
//! proposal.end(invitation, version(3)?)?;
//! proposal.write(credential, None, version(1)?, None, Box::new(*b"the credential record"))?;
//! assert_eq!(proposal.dependencies().len(), 2);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::mem;
use core::time::Duration;

use rscrypto::{ChaCha20Rng, SecretVec};

use crate::approval::{Decision, InstanceId, Waiting};
use crate::cbor::{self, Value};
use crate::client::Client;
use crate::crypto;
use crate::event::{Event, Type};
use crate::id::{Action, AuthorityVersion, Human, Id, Principal, Resource, Unit};
use crate::limits::{Limit, Limits};
use crate::store::{self, Kind, Record};
use crate::time::Reading;

/// The first item of the CBOR form that a request binding digests. Its number changes with the form.
const BINDING_FORM: &str = "rsauthnz.transition.binding.1";

/// The identity of one externally submitted operation: 1 to [`Self::BYTES_MAX`] opaque bytes.
///
/// The client chooses it, for example 16 random bytes, or an existing ceremony or grant identity supplies it. The
/// store keeps one outcome record for each identity.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId(Box<[u8]>);

impl OperationId {
    /// The most bytes in an operation identity.
    pub const BYTES_MAX: usize = 64;

    /// Makes the operation identity `bytes`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::OperationId`] for no bytes or more than [`Self::BYTES_MAX`] bytes.
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        (1..=Self::BYTES_MAX).contains(&bytes.len()).ok_or(Error::OperationId)?;
        Ok(Self(bytes.into()))
    }

    /// A new operation identity: 32 bytes from `random`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn random(random: &mut ChaCha20Rng) -> Self {
        let mut id = [0; 32];
        random.fill_bytes(&mut id);
        Self(id.into())
    }

    /// The identity of the operation with the form `form`: its SHA-256 digest ([`cbor::form`]).
    pub(crate) fn of<'a>(form: impl Into<Vec<Value<'a>>>) -> Self {
        Self(crypto::sha256(&cbor::form(form)).into())
    }

    /// The bytes of the identity.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OperationId({:02x?})", self.0)
    }
}

/// The request binding of a closure: an outcome record that recovery writes for an operation that did not commit. No
/// SHA-256 digest of a request is all zero bytes, so no commit of a request has this outcome record, and each later
/// copy of the closed operation finds it in its atomic commit and refuses.
pub(crate) const CLOSED: [u8; 32] = [0; 32];

/// The request binding of the closure that a void writes for an operation with no hold ([`crate::grant::hold::settle`]),
/// as [`CLOSED`]. It shows that the application refused the operation.
pub(crate) const VOIDED: [u8; 32] = [1; 32];

/// An operation: its identity and its request binding. The store keeps it as the outcome record of the identity.
#[derive(Clone, PartialEq, Eq)]
pub struct Operation {
    /// The identity.
    pub id: OperationId,
    /// The request binding: the SHA-256 digest of the canonical CBOR form
    /// `["rsauthnz.transition.binding.1", actor, action, request]`. A request can hold a secret, so `Debug` does not
    /// show the binding.
    pub binding: [u8; 32],
}

impl Operation {
    /// The answer of a store that keeps `self` as the outcome record of an identity, to the submission `submitted` of
    /// that identity. The same request gets the receipt of the commit, with no artifact, and no second commit.
    ///
    /// Only the commit driver calls it, with an outcome record that it read from the store. A receipt releases
    /// authority, such as the evidence of a sign-in, so no caller can make one without a durable commit.
    pub(crate) fn answer(&self, submitted: &Self) -> Result<Receipt, Error> {
        match self.binding {
            CLOSED => Err(Error::Closed),
            VOIDED => Err(Error::Voided),
            _ if self == submitted => Ok(Receipt {
                operation: self.id.clone(),
                artifact: None,
                first: false,
            }),
            _ => Err(Error::Reuse),
        }
    }
}

impl fmt::Debug for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Operation")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The name of a record in the store: 1 to [`Self::BYTES_MAX`] opaque bytes. The storage contract gives the key of
/// each record kind. A key is no secret: name a record that a secret finds by a keyed digest of the secret.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key(Box<[u8]>);

impl Key {
    /// The most bytes in a key. It is the largest partition key of DynamoDB, and B-tree indexes of PostgreSQL and
    /// MySQL also hold it.
    pub const BYTES_MAX: usize = 2048;

    /// Makes the key `bytes`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Key`] for no bytes or more than [`Self::BYTES_MAX`] bytes.
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        (1..=Self::BYTES_MAX).contains(&bytes.len()).ok_or(Error::Key)?;
        Ok(Self(bytes.into()))
    }

    /// The bytes of the key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({:02x?})", self.0)
    }
}

/// A read of the decision. The commit checks it again, in the same atomic step as its changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dependency {
    /// The policy of the owner of the version is at this version: the policy record of the owner
    /// ([`store::policy_key`]) is at this version.
    Policy(AuthorityVersion),
    /// The record is at this version.
    Version(Key, AuthorityVersion),
    /// No record has this key: an absence, or the uniqueness of the key in its namespace.
    Absent(Key),
}

impl Dependency {
    /// The read of the record at `key` at `version`, or of its absence.
    pub(crate) fn at(key: Key, version: Option<&AuthorityVersion>) -> Self {
        match version {
            Some(version) => Self::Version(key, version.clone()),
            None => Self::Absent(key),
        }
    }

    /// The read of the record at `key`, which gave `record`.
    pub(crate) fn of(key: Key, record: Option<&Record>) -> Self {
        Self::at(key, record.map(|record| &record.version))
    }

    /// Whether `self` and `other` read the same policy or the same record.
    fn reads_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Policy(a), Self::Policy(b)) => a.owner() == b.owner(),
            (Self::Version(a, _) | Self::Absent(a), Self::Version(b, _) | Self::Absent(b)) => a == b,
            _ => false,
        }
    }
}

/// A state change of a proposal.
#[derive(Clone, PartialEq, Eq)]
pub enum Change {
    /// Writes the record at `version`, with the record form `data`. The record is new when the proposal reads it as
    /// absent. Otherwise `version` is later than the version that the proposal read, or the same version when an upgrade
    /// gives the record a new form ([`Driver::upgrade`](crate::store::driver::Driver::upgrade)).
    Write {
        /// The record.
        key: Key,
        /// The new version.
        version: AuthorityVersion,
        /// The end of the record, as the time since the Unix epoch, or `None` for a record with no end. Expiry
        /// removes the record when the earliest time of a reading is past its end, so set the end past the last time
        /// that a check can accept the record.
        end: Option<Duration>,
        /// The record form. It can hold a secret, so `Debug` shows only its length.
        data: Box<[u8]>,
    },
    /// Ends the record: it consumes a one-use value, revokes, or removes. The proposal reads it at a version.
    End(Key),
}

impl Change {
    /// The key of the record that the change writes or ends.
    pub(crate) const fn key(&self) -> &Key {
        match self {
            Self::Write { key, .. } | Self::End(key) => key,
        }
    }
}

impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Write {
                key,
                version,
                end,
                data,
            } => f
                .debug_struct("Write")
                .field("key", key)
                .field("version", version)
                .field("end", end)
                .field("data", &Hidden(data))
                .finish(),
            Self::End(key) => f.debug_tuple("End").field(key).finish(),
        }
    }
}

/// The required audit of a proposal. The commit records it with the operation identity and the key of each change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audit {
    /// The principal that acts.
    pub actor: Principal,
    /// The action of the transition, for example `credential.enroll`.
    pub action: Id<Action>,
    /// The physical time of the decision.
    pub time: Reading,
}

impl Audit {
    /// The audit of the action `action` of this library by `actor` at `time`.
    pub(crate) fn of(actor: Principal, action: &str, time: Reading) -> Self {
        let action = Id::new("rsauthnz", action).expect("each action of this library is a valid identifier");
        Self { actor, action, time }
    }
}

/// An effect intent: a notification, signer, or provider call that the commit records, so that it survives a
/// crash. The application calls the effect after the commit, and it keeps the record until it observes the end of
/// the call.
#[derive(Clone, PartialEq, Eq)]
pub struct Intent {
    effect: Effect,
    payload: Box<[u8]>,
    state: State,
}

/// The kind of call of an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Effect {
    /// A notification, for example to the owner of an account.
    Notification,
    /// A signer.
    Signer,
    /// An external identity provider.
    Provider,
    /// The creation entry of the restore journal for the anchors of the commit, with the CBOR form of the anchors as
    /// its payload. The commit driver adds it to an anchor commit with no consumption, appends the entry after the
    /// commit, and then ends the intent. An application worker skips it.
    Journal,
}

/// The state of an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    /// The application can call the effect.
    Open,
    /// The application calls the effect no more. A call can still be in progress, so the record stays.
    Cancelled,
    /// The application observed the end of the call, so it can remove the record.
    Ended(Ended),
}

/// The observed end of the call of an intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ended {
    /// The call completed.
    Completed,
    /// The resource of the call came back, or the call did not occur.
    Returned,
}

impl Intent {
    /// Makes an open intent of `effect` with the call parameters `payload`. The payload can hold a secret, so `Debug`
    /// shows only its length.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn new(effect: Effect, payload: Box<[u8]>) -> Self {
        Self {
            effect,
            payload,
            state: State::Open,
        }
    }

    /// The kind of call.
    #[must_use]
    pub const fn effect(&self) -> Effect {
        self.effect
    }

    /// The call parameters.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The state.
    #[must_use]
    pub const fn state(&self) -> State {
        self.state
    }

    /// Stops new calls of an open intent. The record stays until the application observes the end of each call.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    pub fn cancel(&mut self) {
        if self.state == State::Open {
            self.state = State::Cancelled;
        }
    }

    /// Records the observed end of the call. The first observed end stays.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    pub fn observe(&mut self, ended: Ended) {
        if !matches!(self.state, State::Ended(_)) {
            self.state = State::Ended(ended);
        }
    }

    /// The version of the intent record: a later state has a later version. A commit that changes the state of a
    /// stored intent reads the record at its version and writes it at the version of the new state.
    #[must_use]
    pub fn version(&self) -> AuthorityVersion {
        let state = match self.state {
            State::Open => 1,
            State::Cancelled => 2,
            State::Ended(_) => 3,
        };
        let owner = Id::new("rsauthnz", "intent").expect("the owner of intent versions is a valid identifier");
        AuthorityVersion::new(owner, &[state]).expect("a one-byte coordinate is valid")
    }

    /// The canonical CBOR form, which the store keeps as the record form of the intent: the array `[effect, state,
    /// payload]`. The effect is 1 for a notification, 2 for a signer, and 3 for a provider. The state is 1 for open,
    /// 2 for cancelled, 3 for completed, and 4 for returned.
    #[must_use]
    pub fn to_cbor(&self) -> Value<'_> {
        let effect = match self.effect {
            Effect::Notification => 1,
            Effect::Signer => 2,
            Effect::Provider => 3,
            Effect::Journal => 4,
        };
        let state = match self.state {
            State::Open => 1,
            State::Cancelled => 2,
            State::Ended(Ended::Completed) => 3,
            State::Ended(Ended::Returned) => 4,
        };
        Value::Array(vec![
            Value::Unsigned(effect),
            Value::Unsigned(state),
            Value::Bytes(&self.payload),
        ])
    }

    /// Reads the canonical CBOR form of an intent.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Intent`] if `value` is not the form of [`Self::to_cbor`].
    pub fn from_cbor(value: &Value<'_>) -> Result<Self, Error> {
        let Value::Array(items) = value else {
            return Err(Error::Intent);
        };
        let [Value::Unsigned(effect), Value::Unsigned(state), Value::Bytes(payload)] = items.as_slice() else {
            return Err(Error::Intent);
        };
        let effect = match effect {
            1 => Effect::Notification,
            2 => Effect::Signer,
            3 => Effect::Provider,
            4 => Effect::Journal,
            _ => return Err(Error::Intent),
        };
        let state = match state {
            1 => State::Open,
            2 => State::Cancelled,
            3 => State::Ended(Ended::Completed),
            4 => State::Ended(Ended::Returned),
            _ => return Err(Error::Intent),
        };
        Ok(Self {
            effect,
            payload: (*payload).into(),
            state,
        })
    }
}

impl fmt::Debug for Intent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Intent")
            .field("effect", &self.effect)
            .field("payload", &Hidden(&self.payload))
            .field("state", &self.state)
            .finish()
    }
}

/// A proposed transition: the operation, the audit, the reads of the decision, the state changes, the effect
/// intents, and a prepared artifact. Only the acceptance of the commit releases the artifact.
#[derive(Debug)]
pub struct Proposal {
    operation: Operation,
    audit: Audit,
    /// The human owner of the agent of [`Audit::actor`], which the audit record names. Only this crate sets it, from
    /// the identity record of the agent, so the caller of a proposal cannot omit or substitute the owner.
    owner: Option<Id<Human>>,
    /// Each action on a resource that the operation of an agent uses, which the audit record keeps. Only the scope of the
    /// agent sets it ([`Granted::propose`](crate::authz::Granted::propose)).
    pub(crate) permissions: Vec<(Id<Action>, Id<Resource>)>,
    /// The unit and the cost that an operation states, which the audit record keeps. Only the charge of a scope sets it
    /// ([`Granted::charge`](crate::authz::Granted::charge)).
    cost: Option<(Id<Unit>, u64)>,
    dependencies: Vec<Dependency>,
    changes: Vec<Change>,
    /// The writes of `changes` with another record form in the release before this one, in that form.
    earlier: Vec<Change>,
    /// The security events of the transition, which the audit record keeps ([`crate::event`]).
    pub(crate) events: Vec<Event>,
    /// The browser of the session of the person who acts, for the activity of the account
    /// ([`Activity`](crate::account::Activity)).
    pub(crate) client: Option<Client>,
    /// The name of the agent that the change concerns, for the same activity: its identity ends with it.
    pub(crate) agent: Option<Box<str>>,
    /// Each request of the agent that its owner decided, for the same activity. `None` for a request for a grant.
    pub(crate) decided: Box<[(InstanceId, Option<Decision>)]>,
    /// The record of the short secret that authenticated the agent of [`Audit::actor`], which the audit record names.
    pub(crate) secret: Option<Key>,
    intents: Vec<Intent>,
    /// In a box, because only the proposal of an issuance has one.
    artifact: Option<Box<Prepared>>,
    deadline: Option<Duration>,
    limits: Limits,
}

impl Proposal {
    /// Starts the proposal of the operation `id`, with the required `audit` and the request binding of its actor, its
    /// action, and `request`. The proposal holds at most [`Limits::dependencies`] dependencies and
    /// [`Limits::intents`] intents.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). The binding is one SHA-256 digest of the canonical CBOR
    /// form `["rsauthnz.transition.binding.1", actor, action, request]`. `request` must encode within `limits`, and the
    /// encoder refuses it at the first bound, before more work.
    ///
    /// An agent acts only under the grant of its owner, so the actor of `audit` is a human or a workload. The proposal
    /// of an operation of an agent comes from the scope of its grant
    /// ([`Granted::propose`](crate::authz::Granted::propose)), whose audit names the owner.
    ///
    /// # Errors
    ///
    /// [`Error::Agent`] if the actor is an agent, and [`Error::Request`] if `request` has no CBOR encoding within
    /// `limits`.
    pub fn new(id: OperationId, audit: Audit, request: &Value<'_>, limits: Limits) -> Result<Self, Error> {
        (!matches!(audit.actor, Principal::Agent(_))).ok_or(Error::Agent)?;
        Self::start(id, audit, request, limits)
    }

    /// The proposal of [`Self::new`] for any actor. A proposal of an agent names its owner with [`Self::attribute`],
    /// except the enrollment request of an agent that has no owner yet.
    pub(crate) fn start(id: OperationId, audit: Audit, request: &Value<'_>, limits: Limits) -> Result<Self, Error> {
        let request = cbor::encode(request, limits).map_err(Error::Request)?;
        let prefix = cbor::prefix(&[Value::Text(BINDING_FORM), audit.actor.to_cbor(), audit.action.to_cbor()]);
        let binding = crypto::sha256_parts(&[&prefix, &request]);
        Ok(Self {
            operation: Operation { id, binding },
            audit,
            owner: None,
            permissions: Vec::new(),
            cost: None,
            dependencies: Vec::new(),
            changes: Vec::new(),
            earlier: Vec::new(),
            events: Vec::new(),
            client: None,
            agent: None,
            decided: Box::default(),
            secret: None,
            intents: Vec::new(),
            artifact: None,
            deadline: None,
            limits,
        })
    }

    /// Adds a read of the decision to the dependencies. A second equal read adds nothing.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Changed`] if the proposal read the same policy or record with another result, and
    /// [`Error::Limit`] with [`Limit::Dependencies`] for a dependency past [`Limits::dependencies`].
    pub fn read(&mut self, dependency: Dependency) -> Result<(), Error> {
        if let Some(earlier) = self.dependencies.iter().find(|earlier| earlier.reads_same(&dependency)) {
            return (*earlier == dependency).ok_or(Error::Changed);
        }
        (self.dependencies.len() < self.limits.dependencies).ok_or(Error::Limit(Limit::Dependencies))?;
        self.dependencies.push(dependency);
        Ok(())
    }

    /// Adds the read of the record at `key`, and its write at `version` with the end `end` and the record form `data`
    /// ([`Change::Write`]). The read gave the version `previous`, or `None` for no record. Only the commit writes an
    /// audit or an outcome record ([`Kind::Audit`], [`Kind::Outcome`]). A change of a [`Kind::Policy`] or a
    /// [`Kind::Tuple`] record states its security event ([`crate::event`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::read`]. [`Error::Change`] if `version` is not later than `previous`, if another change
    /// names the record, or if `key` is the key of an audit or an outcome record.
    pub fn write(
        &mut self,
        key: Key,
        previous: Option<&AuthorityVersion>,
        version: AuthorityVersion,
        end: Option<Duration>,
        data: Box<[u8]>,
    ) -> Result<(), Error> {
        let read = Dependency::at(key.clone(), previous);
        self.change(
            read,
            Change::Write {
                key,
                version,
                end,
                data,
            },
        )
    }

    /// Adds the read of the record at `key`, which gave `version`, and its end ([`Change::End`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::read`]. [`Error::Change`] if another change names the record, or if `key` is the key of an
    /// audit or an outcome record.
    pub fn end(&mut self, key: Key, version: AuthorityVersion) -> Result<(), Error> {
        self.change(Dependency::Version(key.clone(), version), Change::End(key))
    }

    /// Adds `change` with its read `read`. Thus the changes are at most [`Limits::dependencies`].
    pub(crate) fn change(&mut self, read: Dependency, change: Change) -> Result<(), Error> {
        let earlier = matches!((&read, &change), (Dependency::Version(_, read), Change::Write { version, .. })
            if version.compare(read) != Ok(Ordering::Greater));
        let again = self.changes.iter().any(|earlier| earlier.key() == change.key());
        let kind = Kind::of(change.key());
        let committed = matches!(kind, Some(Kind::Audit | Kind::Outcome));
        (!earlier && !again && !committed).ok_or(Error::Change)?;
        self.read(read)?;
        let event = match kind {
            Some(Kind::Policy) => Some(Type::PolicyChanged),
            Some(Kind::Tuple) => Some(Type::RelationChanged),
            _ => None,
        };
        // One event tells each change of its type.
        if let Some(event) = event.filter(|event| !self.events.iter().any(|stated| stated.is(*event))) {
            self.event(event, &[]);
        }
        self.changes.push(change);
        Ok(())
    }

    /// States a security event of the transition with the members `members` ([`crate::event`]).
    pub(crate) fn event(&mut self, kind: Type, members: &[(&str, &dyn fmt::Display)]) {
        self.events.push(Event::new(kind, members));
    }

    /// States the change `change` of a credential of the type `credential` of the principal `subject`.
    pub(crate) fn credential(&mut self, subject: (&str, &dyn fmt::Display), credential: &str, change: &str) {
        let claims: [(&str, &dyn fmt::Display); 3] =
            [subject, ("credential_type", &credential), ("change_type", &change)];
        self.event(Type::CredentialChange, &claims);
    }

    /// Adds an effect intent.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] with [`Limit::Intents`] for an intent past [`Limits::intents`].
    pub fn intend(&mut self, intent: Intent) -> Result<(), Error> {
        (self.intents.len() < self.limits.intents).ok_or(Error::Limit(Limit::Intents))?;
        self.intents.push(intent);
        Ok(())
    }

    /// Sets the prepared artifact, for example a credential that [`Draft::finish`](crate::credential::Draft::finish)
    /// gives. The artifact names its issuance record: the record that the transition that issues it writes, such as
    /// the record of the serial of a credential ([`Draft::record`](crate::credential::Draft::record)). The proposal
    /// must already write that record at that version, so an artifact never commits with an unrelated transition. It
    /// stays private until the acceptance of this exact proposal, and only the receipt of that acceptance releases
    /// it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Prepared`] if the proposal has an artifact, or no change writes the issuance record of `artifact` at
    /// its version.
    pub fn prepare(&mut self, artifact: Prepared) -> Result<(), Error> {
        let issued = self.changes.iter().any(|change| {
            matches!(change, Change::Write { key, version, .. } if *key == artifact.record && *version == artifact.version)
        });
        (self.artifact.is_none() && issued).ok_or(Error::Prepared)?;
        self.artifact = Some(Box::new(artifact));
        Ok(())
    }

    /// Sets the deadline of the commit, as the time since the Unix epoch: the end of the authority that the decision
    /// read, such as the end of a one-use value, of a challenge, or of a checked scope. A proposal keeps its earliest
    /// deadline. The binding reads its own clock in the atomic step of the commit
    /// ([`Store::commit`](crate::store::Store::commit)). When that reading can be at or after the deadline, the commit
    /// refuses with [`Error::Expired`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    pub fn until(&mut self, deadline: Duration) {
        self.deadline = Some(self.deadline.map_or(deadline, |earlier| earlier.min(deadline)));
    }

    /// The deadline of the commit, or `None` for a commit with no deadline.
    #[must_use]
    pub const fn deadline(&self) -> Option<Duration> {
        self.deadline
    }

    /// The operation: its identity and its request binding.
    #[must_use]
    pub const fn operation(&self) -> &Operation {
        &self.operation
    }

    /// The required audit.
    #[must_use]
    pub const fn audit(&self) -> &Audit {
        &self.audit
    }

    /// The human owner of the agent that acts, or `None` for a human, a workload, or the enrollment request of an agent
    /// that has no owner yet. The audit record names it ([`crate::store::audit_record`]).
    #[must_use]
    pub const fn owner(&self) -> Option<&Id<Human>> {
        self.owner.as_ref()
    }

    /// Names `owner` as the human owner of the agent of [`Audit::actor`]. Call it only with the owner of the current
    /// identity record of the agent.
    pub(crate) fn attribute(&mut self, owner: Id<Human>) {
        assert!(
            matches!(self.audit.actor, Principal::Agent(_)),
            "only the proposal of an agent names an owner"
        );
        self.owner = Some(owner);
    }

    /// Records the unit and the cost that the operation states, which the audit record keeps.
    pub(crate) fn charge(&mut self, unit: Id<Unit>, cost: u64) {
        self.cost = Some((unit, cost));
    }

    /// The unit and the cost that the operation states, or `None`.
    #[must_use]
    pub fn cost(&self) -> Option<(&Id<Unit>, u64)> {
        self.cost.as_ref().map(|(unit, cost)| (unit, *cost))
    }

    /// The reads of the decision, in the order of the first read of each policy and record.
    #[must_use]
    pub fn dependencies(&self) -> &[Dependency] {
        &self.dependencies
    }

    /// The state changes.
    #[must_use]
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// The effect intents.
    #[must_use]
    pub fn intents(&self) -> &[Intent] {
        &self.intents
    }

    /// The proposal that a restore commits again for an in-doubt consumption: the operation of the consumption entry,
    /// with its request binding, so that the outcome record answers the request of the first attempt.
    pub(crate) fn again(operation: Operation, audit: Audit, limits: Limits) -> Self {
        Self {
            operation,
            audit,
            owner: None,
            permissions: Vec::new(),
            cost: None,
            dependencies: Vec::new(),
            changes: Vec::new(),
            earlier: Vec::new(),
            events: Vec::new(),
            client: None,
            agent: None,
            decided: Box::default(),
            secret: None,
            intents: Vec::new(),
            artifact: None,
            deadline: None,
            limits,
        }
    }

    /// Adds the closure `closure` of `operation`, [`CLOSED`] or [`VOIDED`], until `end`: the read of the absence of its
    /// outcome record, and the write of that record. Only the recovery of the commit driver and a void of no hold write an
    /// outcome record of another operation, so this skips the rule of [`Self::change`], and it adds one read and one
    /// change past the limits.
    pub(crate) fn close(&mut self, operation: &OperationId, closure: [u8; 32], end: Option<Duration>) {
        let key = store::outcome_key(operation);
        self.dependencies.push(Dependency::Absent(key.clone()));
        self.changes.push(Change::Write {
            key,
            version: store::written_once("outcome"),
            end,
            data: closure.into(),
        });
    }

    /// Adds a read of the decision past the limits of the proposal, in place of an earlier read of the record: the commit
    /// driver reads the dead-version record of a new record of a key that can name a record again ([`Kind::Ended`]).
    pub(crate) fn depend(&mut self, dependency: Dependency) {
        self.dependencies.retain(|earlier| !earlier.reads_same(&dependency));
        self.dependencies.push(dependency);
    }

    /// Adds a write of the dead-version record `key` at `version` with no read of it, past the limits of the proposal.
    /// The commit driver adds it to a commit that ends the record that `key` names. That commit reads the ended record
    /// at its version, so two writes of one dead-version record never commit from one state.
    pub(crate) fn mark(&mut self, key: Key, version: AuthorityVersion) {
        self.changes.push(Change::Write {
            key,
            version,
            end: None,
            data: Box::default(),
        });
    }

    /// Gives the last write the form `form` of its record in the release before this one ([`store::earlier`]).
    pub(crate) fn earlier(&mut self, form: Box<[u8]>) {
        let mut write = self.changes.last().cloned();
        if let Some(Change::Write { data, .. }) = &mut write {
            *data = form;
        }
        self.earlier.extend(write);
    }

    /// Writes each record in the form of the release before this one when `earlier` holds, for a store that has no upgrade
    /// yet. Gives `earlier`, or `None` when no form of the writes changed.
    pub(crate) fn lower(&mut self, earlier: bool) -> Option<bool> {
        let writes = mem::take(&mut self.earlier);
        let changed = !writes.is_empty();
        for lower in writes.into_iter().filter(|_| earlier) {
            if let Some(write) = self.changes.iter_mut().find(|change| change.key() == lower.key()) {
                *write = lower;
            }
        }
        changed.then_some(earlier)
    }

    /// Gives each write with a form of the release before this one its form of this release, after an upgrade began.
    pub(crate) fn raise(&mut self) {
        for change in &mut self.changes {
            if let Change::Write { data, .. } = change
                && let Some(form) = store::earlier::current(data, self.limits)
            {
                *data = form;
            }
        }
    }

    /// Adds the write of `data` in place of the record of `key` with the version `version` and the end `end`, which stay: the
    /// record keeps its meaning, so each read of that version stays valid. The commit still reads the version.
    pub(crate) fn rewrite(&mut self, key: Key, version: AuthorityVersion, end: Option<Duration>, data: Box<[u8]>) {
        self.dependencies
            .push(Dependency::Version(key.clone(), version.clone()));
        self.changes.push(Change::Write {
            key,
            version,
            end,
            data,
        });
    }

    /// Adds the guard of an owner turn: the read of `key` at `held`, and its write at `next` with `data`. The commit
    /// driver adds one guard for each owner of an anchor change, past the limits of the proposal, so an application
    /// proposal at its limits stays valid.
    pub(crate) fn guard(&mut self, key: Key, held: AuthorityVersion, next: AuthorityVersion, data: Box<[u8]>) {
        assert!(
            next.compare(&held) == Ok(Ordering::Greater),
            "the next turn version follows the held one"
        );
        self.dependencies.push(Dependency::Version(key.clone(), held));
        self.changes.push(Change::Write {
            key,
            version: next,
            end: None,
            data,
        });
    }

    /// The receipt of the accepted proposal, which releases the prepared artifact. Only the commit of the proposal
    /// accepts it.
    pub(crate) fn accept(self) -> Receipt {
        Receipt {
            operation: self.operation.id,
            artifact: self.artifact,
            first: true,
        }
    }
}

/// The receipt of an accepted proposal.
#[derive(Debug)]
pub struct Receipt {
    operation: OperationId,
    artifact: Option<Box<Prepared>>,
    first: bool,
}

impl Receipt {
    /// The identity of the operation that committed.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// Whether this call committed the operation. At most one receipt of an operation gives `true`. It is `false` for a
    /// repeated request, which gets the receipt of the first commit, and for a commit whose reply the store lost.
    #[must_use]
    pub const fn is_first(&self) -> bool {
        self.first
    }

    /// The prepared artifact, which the acceptance of the commit releases. The receipt of a lookup has none: the
    /// store never keeps the artifact.
    #[must_use]
    pub fn artifact(&self) -> Option<&[u8]> {
        self.artifact.as_deref().map(Prepared::bytes)
    }
}

/// The outcome of the commit of a proposal.
#[derive(Debug)]
pub enum Outcome {
    /// The commit accepted the proposal.
    Accepted(Receipt),
    /// A dependency changed before the commit, so nothing committed.
    Conflict,
    /// The commit refused the proposal, so nothing committed. The refusal stays true.
    Refused(Error),
    /// The commit can have occurred: its response was lost, or a restore lost its outcome record.
    Unknown(Operation),
}

impl Outcome {
    /// The recovery of the caller, or `None` for an accepted proposal.
    #[must_use]
    pub fn recovery(&self) -> Option<Recovery> {
        match self {
            Self::Accepted(_) => None,
            Self::Conflict => Some(Recovery::Restart),
            Self::Refused(error) => Some(error.recovery()),
            Self::Unknown(_) => Some(Recovery::Lookup),
        }
    }
}

/// The recovery of the caller after an outcome or an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Recovery {
    /// Look up the outcome of the same operation identity
    /// ([`Driver::lookup`](crate::store::driver::Driver::lookup)). Only the holder of the [`Operation`], such as the
    /// server, can look it up. Never submit the request as a new operation: the first attempt can have committed.
    Lookup,
    /// Nothing committed, and the host cannot serve the request now: it has no room, or its store, its custody, or a
    /// service that it needs does not answer. Send the request again after a moment.
    Wait,
    /// Nothing committed. Read the current state again, and propose again as a new operation.
    Restart,
    /// Nothing committed. The request has no session, or its session ended. Clear the cookie of an ended session, and
    /// sign in.
    SignIn,
    /// Nothing committed. The change needs a fresh user verification of the account
    /// ([`account::Fresh`](crate::account::Fresh)): sign in with a passkey that replaces the session, then propose
    /// again as a new operation.
    Verify,
    /// Nothing committed. A removal or an erasure ended the passkey of the sign-in, so the server never accepts it again
    /// ([`passkey::Error::Removed`](crate::passkey::Error::Removed)). Tell the provider of the passkey to forget it
    /// (`signalUnknownCredential` of WebAuthn Level 3), and sign in with another passkey.
    Forget,
    /// Refuse the request. Stop this attempt without an automatic retry.
    Refuse,
}

/// The cause of a refused proposal. No error holds a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The operation identity has no bytes or more than [`OperationId::BYTES_MAX`] bytes.
    OperationId,
    /// The key has no bytes or more than [`Key::BYTES_MAX`] bytes.
    Key,
    /// The request has no CBOR encoding within the limits.
    Request(cbor::Error),
    /// The proposal is larger than a bound of [`Limits`].
    Limit(Limit),
    /// The decision read the same policy or record twice, with two results: the state changed between the reads.
    Changed,
    /// The version of a write is not later than the version that the decision read, another change names the record, or
    /// the change names an audit or an outcome record, which only the commit writes.
    Change,
    /// The operation identity has the outcome record of another request.
    Reuse,
    /// The stored form of an intent is not valid.
    Intent,
    /// The change ends the last sign-in method of an account, or the last administrator binding of the authority, that
    /// the restore journal records as live.
    LastAnchor,
    /// The proposal has an artifact, or no change writes the issuance record of the artifact at its version.
    Prepared,
    /// The reading of the clock of the binding at the commit can be at or after the deadline of the proposal, or it has
    /// no bound. Nothing committed.
    Expired,
    /// The replay record of a signature that the proposal writes does not fit the capacity of the store
    /// ([`Commit::Full`](crate::store::Commit::Full)). Nothing committed: sign the request again later.
    Full,
    /// The actor of the audit is an agent. An agent acts only under the grant of its owner: take the proposal from the
    /// scope of the request ([`Granted::propose`](crate::authz::Granted::propose)).
    Agent,
    /// Recovery closed the operation identity after a lost reply: the operation did not commit, and it can never
    /// commit. Start the request again with a fresh identity.
    Closed,
    /// The application voided the operation before its hold committed ([`crate::grant::hold`]): the operation did not
    /// commit, and it can never commit.
    Voided,
    /// A permission of the scope needs a one-use approval of its owner, and the scope holds no consumption of one.
    /// Consume the approval of the operation first ([`Approvals::consume`](crate::approval::Approvals::consume)).
    Approval,
    /// A permission of the scope has a budget, and the scope holds no charge of the cost of the operation. State the
    /// cost of the operation that executes first ([`Granted::charge`](crate::authz::Granted::charge)).
    Cost,
}

/// The meaning of a refusal beyond its [`Recovery`], for a caller that acts on it, such as an agent. A binding sends it
/// as the problem type of [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457). A refusal with no cause means no more
/// than its recovery. A cause concerns only the authority of the caller or its own journey, so it tells no caller
/// whether another account exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Cause {
    /// The operation needs a one-use approval of the owner ([`crate::approval`]): send the owner to the approval page, and
    /// send the same request again after the approval ([`Recover::waiting`]).
    ApprovalRequired,
    /// The owner denied an approval of the agent ([`Recover::reason`]): stop the operation, or ask again after the
    /// cool-down.
    ApprovalDenied,
    /// The most requests of the agent, or of its owner, wait for the owner: ask again after the owner decided one.
    ApprovalsFull,
    /// The cost is over the rest of the budget in its window: wait for the next window, or ask the owner.
    BudgetSpent,
    /// The grant or the credential of the agent ended: ask the owner for a new grant, or get a new credential.
    GrantEnded,
    /// Another account holds the name: choose another one.
    NameTaken,
    /// No account links the identity of a provider sign-in: make an account with the provider, or link the identity to an
    /// account.
    NoAccount,
    /// The sign-in of the session verified no user, and another one of its kind verifies none: sign in with a passkey. A
    /// person with no passkey adds one first ([`account::Recent`](crate::account::Recent)).
    PasskeyRequired,
    /// The site holds no usable API grant of a provider: the owner connects the provider again.
    ProviderConsent,
    /// The token of a run of a workload is not of the workload that the owner approved: compare its claims with the
    /// approval.
    WorkloadMismatch,
}

impl Cause {
    /// Each cause.
    pub const ALL: [Self; 10] = [
        Self::ApprovalRequired,
        Self::ApprovalDenied,
        Self::ApprovalsFull,
        Self::BudgetSpent,
        Self::GrantEnded,
        Self::NameTaken,
        Self::NoAccount,
        Self::PasskeyRequired,
        Self::ProviderConsent,
        Self::WorkloadMismatch,
    ];

    /// The name of the cause, which never changes after the first release.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ApprovalRequired => "approval-required",
            Self::ApprovalDenied => "approval-denied",
            Self::ApprovalsFull => "approvals-full",
            Self::BudgetSpent => "budget-spent",
            Self::GrantEnded => "grant-ended",
            Self::NameTaken => "name-taken",
            Self::NoAccount => "no-account",
            Self::PasskeyRequired => "passkey-required",
            Self::ProviderConsent => "provider-consent",
            Self::WorkloadMismatch => "workload-mismatch",
        }
    }
}

/// The recovery of a refusal: the action of its caller. Each error that a request can reach implements it, so a
/// binding maps each one to its response in one place, such as `rsauthnz_http::Problem`.
pub trait Recover {
    /// The recovery of the caller after this refusal.
    #[must_use]
    fn recovery(&self) -> Recovery;

    /// The cause of this refusal beyond its recovery, or `None`. An error that wraps another one gives its cause.
    #[must_use]
    fn cause(&self) -> Option<Cause> {
        None
    }

    /// The approval that the refused operation waits for, or `None`.
    #[must_use]
    fn waiting(&self) -> Option<&Waiting> {
        None
    }

    /// The reason that the owner gave for a denial, or `None`.
    #[must_use]
    fn reason(&self) -> Option<&str> {
        None
    }
}

impl Recover for Error {
    /// The recovery of the caller: propose again after [`Error::Changed`] and [`Error::Closed`], wait after
    /// [`Error::Full`], and refuse each other request.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Changed | Self::Closed => Recovery::Restart,
            Self::Full => Recovery::Wait,
            Self::OperationId
            | Self::Key
            | Self::Request(_)
            | Self::Limit(_)
            | Self::Change
            | Self::Reuse
            | Self::Intent
            | Self::LastAnchor
            | Self::Prepared
            | Self::Expired
            | Self::Voided
            | Self::Agent
            | Self::Approval
            | Self::Cost => Recovery::Refuse,
        }
    }

    fn cause(&self) -> Option<Cause> {
        matches!(self, Self::Approval).then_some(Cause::ApprovalRequired)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OperationId => f.write_str("the operation identity is empty or too long"),
            Self::Key => f.write_str("the key is empty or too long"),
            Self::Request(error) => write!(f, "the request has no CBOR encoding within the limits: {error}"),
            Self::Limit(Limit::Dependencies) => f.write_str("the proposal has too many dependencies"),
            Self::Limit(Limit::Intents) => f.write_str("the proposal has too many effect intents"),
            Self::Limit(_) => f.write_str("the proposal is larger than a bound of the limits"),
            Self::Changed => f.write_str("the state changed between two reads of the decision"),
            Self::Change => f.write_str("the proposal does not allow the change"),
            Self::Reuse => f.write_str("the operation identity is in use for another request"),
            Self::Intent => f.write_str("the stored form of the intent is not valid"),
            Self::LastAnchor => f.write_str("the change ends the last sign-in method or administrator binding"),
            Self::Prepared => f.write_str("the proposal does not write the issuance record of the artifact"),
            Self::Expired => f.write_str("the commit can be at or after the deadline of the proposal"),
            Self::Full => f.write_str("the replay record of the signature does not fit the capacity of the store"),
            Self::Agent => f.write_str("the actor is an agent, which acts only under the scope of its grant"),
            Self::Closed => f.write_str("recovery closed the operation, which did not commit and never commits"),
            Self::Voided => f.write_str("the application voided the operation, which did not commit and never commits"),
            Self::Approval => f.write_str("a permission needs a one-use approval, and the scope consumes none"),
            Self::Cost => f.write_str("a permission has a budget, and the scope holds no charge of the cost"),
        }
    }
}

impl core::error::Error for Error {}

/// A prepared artifact: a signed result, such as a credential, that gives authority only after its transition commits.
/// It names its issuance record: the key and the version of the record that its transition writes. It has no public
/// constructor and no accessor of its bytes. [`Proposal::prepare`] takes it only for a proposal that writes its
/// issuance record, and only [`Receipt::artifact`] of the accepted proposal gives its bytes. Thus no caller can
/// release it before the commit, or with another transition. An artifact can be a bearer value, such as a bootstrap
/// value, so its memory is cleared when the receipt drops.
pub struct Prepared {
    bytes: SecretVec,
    record: Key,
    version: AuthorityVersion,
}

impl Prepared {
    /// The prepared artifact with the bytes `bytes`, whose transition writes the record `record` at `version`. It
    /// keeps the allocation of `bytes`, with no copy, and clears it when it drops.
    pub(crate) const fn new(bytes: Vec<u8>, record: Key, version: AuthorityVersion) -> Self {
        Self {
            bytes: SecretVec::from_vec(bytes),
            record,
            version,
        }
    }

    /// The bytes of the artifact.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.as_bytes()
    }
}

impl fmt::Debug for Prepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prepared")
            .field("bytes", &Hidden(self.bytes()))
            .field("record", &self.record)
            .field("version", &self.version)
            .finish()
    }
}

/// Bytes that can hold a secret. `Debug` shows only their length.
struct Hidden<'a>(&'a [u8]);

impl fmt::Debug for Hidden<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hidden").field("len", &self.0.len()).finish()
    }
}

#[cfg(test)]
mod tests;

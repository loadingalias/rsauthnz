//! Operation approval: the human owner of an agent approves one exact operation of the agent with a passkey, once.
//!
//! A permission of a grant can require approval of each operation ([`grant::Approval::Required`]), or of each operation
//! whose cost is over the threshold of its budget ([`grant::Approval::Above`]). The check of the request of the agent gives its scope
//! ([`Granted`]), whose [`Granted::needs_approval`] says whether the operation needs an approval. Then the agent asks
//! for an approval of the operation:
//!
//! 1. The agent gives a typed [`Operation`]: a [`Type`] that the application declares, and one value of each of its
//!    fields, which [`Operation::new`] checks against its kind. It also gives a lifetime of at most [`LIFETIME_MAX`]
//!    ([`Approvals::request`]). For a permission with a budget, the cost of the operation is the value of the cost field
//!    of its type, in the unit of the budget. The request names the grant (its owner, its agent, and its revision), the
//!    audience of the credential of the agent, the action on the resource, the end, and the canonical form of the
//!    operation.
//! 2. One commit writes a pending instance: its own random identity of [`INSTANCE_BYTES`] bytes, a nonce of
//!    [`NONCE_BYTES`] random bytes, and the complete request. The commit reads the identity of the agent, its grant,
//!    and the policy version of the scope, so a revocation or a change before it refuses. The instance takes one of
//!    the [`PENDING_MAX`] slots of its agent until its consumption or its end, so the next request refuses with
//!    [`Error::Pending`] when the agent holds each slot.
//! 3. The challenge of the WebAuthn assertion of the owner is the SHA-256 digest of the instance identity, the nonce,
//!    and the complete request, under the domain `rsauthnz.approval.challenge.1` ([`challenge`]). Two requests with
//!    identical operations get different instances, so different challenges, and an assertion for one instance cannot
//!    approve another. An auditor who has the operation, the descriptor of its type, and the fields of the instance
//!    calculates again what the assertion signed.
//!
//! 4. The owner reads the instance on the approval page of the application ([`Approvals::instance`]): the card shows
//!    the title of the type, and each field with its label and its value. The owner approves
//!    with a passkey assertion with user verification over the challenge ([`Approvals::approve`]). The check takes the
//!    assertion, the current grant, and the current authority of the owner. One commit consumes the pending instance
//!    and records the one-use approval of its digest, with the algorithm of the passkey, the time of the approval, and
//!    the possible-clone signal of the passkey. The receipt ([`Approved`]) binds the instance identity, the nonce, and
//!    the digest, and it names the type, its version, and the digest of its descriptor.
//! 5. Each later check of the approval ([`Approvals::approved`]) reads the retired set of the authority: an approval
//!    whose passkey has a retired algorithm refuses, unless it is from before the time of compromise of the
//!    retirement.
//! 6. The operation consumes the approval in its own commit ([`Approvals::consume`]). The route builds the typed
//!    operation that executes from its own inputs, and for a permission with a budget it charges the cost of that
//!    operation ([`Granted::charge`]). The check compares the digest of that operation with the approved digest. A
//!    changed value, type, version, or label refuses. The scope then proposes the operation with the end of the approval
//!    ([`Granted::propose`]). So the approval and the operation commit together or not at all, a scope that needs an
//!    approval proposes nothing without one, and an approval of one cost never approves another.
//!
//! WebAuthn does not show the operation to the human: the card of the approval page does, from the type and the values.
//! The guarantee is that the card shows each field of the operation that executes with the labels of its type, and no
//! text of the agent outside a text field, not that the human read it.
//!
//! The owner can deny a pending instance instead ([`Approvals::deny`]). One commit ends it, frees its slots, and starts
//! the cool-down of its agent: each new request of that agent refuses with [`Error::CoolDown`] for [`COOL_DOWN`]. The
//! next read of the instance by the agent gives [`Error::Denied`]. An approval and a denial of one instance read it at
//! one version, so one of them commits. The pending instances of one owner, across each of its agents, have the limit
//! [`OWNER_PENDING_MAX`] too. Thus a flood of requests stops at two limits, and a denied agent cannot ask again at once.
//!
//! A pending instance and an approval are not authority anchors: their consumption writes no journal entry, and a
//! restore ends each pending instance and each approval. A restore ends each cool-down too: a cool-down is flood
//! control, not authority.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscrypto::ChaCha20Rng;

mod ask;
mod operation;

pub use ask::{ASK_LIFETIME, Ask, Asked, ask_statement};

pub use operation::{
    CHOICES_MAX, DECIMALS_MAX, DESCRIPTOR_BYTES_MAX, Declaration, FIELD_NAME_BYTES_MAX, FIELDS_MAX, Field, FieldKind,
    FieldValue, HTTPS_BYTES_MAX, LABEL_BYTES_MAX, OPERATION_BYTES_MAX, Operation, TEXT_BYTES_MAX, Type,
};

use crate::agent::Identity;
use crate::authz::{self, Granted, Policy};
use crate::cbor::{self, Value};
use crate::crypto::{self, Algorithm, Primitive};
use crate::grant::{self, Grant, Grants};
use crate::id::{Action, Agent, Audience, Authority, AuthorityVersion, Human, Id, Principal, Resource};
use crate::limits::Limits;
use crate::passkey::{self, Assertion, RelyingParty};
use crate::retire;
use crate::store::driver::{Driver, Plan, Stamp};
use crate::store::{Kind, READ_KEYS_MAX, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Cause, Change, Dependency, Key, OperationId, Proposal, Recover, Recovery};

/// The longest lifetime of a pending instance: 5 minutes.
pub const LIFETIME_MAX: Duration = Duration::from_secs(5 * 60);

/// The most pending instances of one agent: 8. An instance holds one slot of its agent from its request until its
/// consumption or its end, also after its approval. A restore ends each slot with its instance.
pub const PENDING_MAX: usize = 8;

// A request reads the slots of its agent in one call, and an instance keeps its slot in one byte.
const _: () = assert!(PENDING_MAX <= READ_KEYS_MAX && PENDING_MAX <= 256);

/// The most pending instances of one owner, across each of its agents: 16. An instance holds one slot of its owner as it
/// holds one slot of its agent.
pub const OWNER_PENDING_MAX: usize = 16;

// A request reads the slots of its owner in one call, and an instance keeps its slot in one byte.
const _: () = assert!(OWNER_PENDING_MAX <= READ_KEYS_MAX && OWNER_PENDING_MAX <= 256);

/// The time after a denial in which each new request of the denied agent refuses: 5 minutes, the longest lifetime of an
/// instance. A restore can end it early.
pub const COOL_DOWN: Duration = Duration::from_secs(5 * 60);

/// The bytes of the identity of an instance.
pub const INSTANCE_BYTES: usize = 16;

/// The bytes of the nonce of an instance.
pub const NONCE_BYTES: usize = 32;

/// The name of the form of a request.
const REQUEST_FORM: &str = "rsauthnz.approval.request.3";

/// The domain of a challenge.
const CHALLENGE_FORM: &str = "rsauthnz.approval.challenge.1";

/// The name of the form of a pending instance record, and the domain of its key.
const PENDING_FORM: &str = "rsauthnz.approval.pending.4";

/// The name of the form of an approval record.
const APPROVED_FORM: &str = "rsauthnz.approval.approved.4";

/// The name of the form of a slot record, and the domain of its key.
const SLOT_FORM: &str = "rsauthnz.approval.slot.1";

/// The first item of the record of a denied instance, of the key of a slot of an owner, and of the cool-down record of
/// an agent.
const DENIED_FORM: &str = "rsauthnz.approval.denied.1";
const OWNER_SLOT_FORM: &str = "rsauthnz.approval.owner-slot.1";
const COOL_DOWN_FORM: &str = "rsauthnz.approval.cool-down.1";

/// The domain of the operation identity of an approval.
const OPERATION_FORM: &str = "rsauthnz.approval.operation.1";

/// The actions of the audit records of a request, of an approval, and of an approval with the possible-clone signal.
const REQUEST_ACTION: &str = "approval.request";
const APPROVE_ACTION: &str = "approval.approve";
const APPROVE_CLONE_ACTION: &str = "approval.approve.possible-clone";
const DENY_ACTION: &str = "approval.deny";

/// The identity of an approval instance.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct InstanceId([u8; INSTANCE_BYTES]);

impl InstanceId {
    /// The identity with the bytes `bytes`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; INSTANCE_BYTES]) -> Self {
        Self(bytes)
    }

    /// The bytes of the identity.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; INSTANCE_BYTES] {
        &self.0
    }

    /// The base64url text of the identity: 22 characters.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn text(&self) -> alloc::string::String {
        let mut text = [0; 22];
        let text = Url
            .encode(&self.0, &mut text)
            .expect("16 bytes have 22 base64url characters");
        core::str::from_utf8(text).expect("base64url is ASCII").into()
    }

    /// The identity of the base64url text `text`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Instance`] for a text that is not 22 base64url characters.
    pub fn parse(text: &str) -> Result<Self, Error> {
        (text.len() == 22).ok_or(Error::Instance)?;
        let mut bytes = [0; INSTANCE_BYTES];
        Url.decode(text.as_bytes(), &mut bytes).map_err(|_| Error::Instance)?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InstanceId").field(&self.text()).finish()
    }
}

/// The complete request of an approval: the grant, the audience, the action on the resource, the end, and the typed
/// operation. Its canonical CBOR form ([`Self::form`]) is the request that the challenge binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The authority of the grant.
    pub authority: Id<Authority>,
    /// The agent of the grant, which asks.
    pub agent: Id<Agent>,
    /// The human owner of the agent, who approves.
    pub owner: Id<Human>,
    /// The revision of the grant.
    pub revision: Stamp,
    /// The audience of the credential of the agent: the verifier that executes the operation.
    pub audience: Id<Audience>,
    /// The action of the operation.
    pub action: Id<Action>,
    /// The resource of the operation.
    pub resource: Id<Resource>,
    /// The end of the instance, as the time since the Unix epoch in whole seconds.
    pub expires: Duration,
    /// The typed operation.
    pub operation: Operation,
}

impl Request {
    /// The canonical CBOR form `["rsauthnz.approval.request.3", authority, agent, owner, revision, audience, action,
    /// resource, expires, operation]`, with `expires` in seconds since the Unix epoch, and the canonical form of the
    /// operation ([`Operation::form`]) as a byte string.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Form`] for a request with no form within [`Limits::default`], such as one with identifiers that are too
    /// long.
    pub fn form(&self) -> Result<Vec<u8>, Error> {
        let form = Value::Array(vec![
            Value::Text(REQUEST_FORM),
            self.authority.to_cbor(),
            self.agent.to_cbor(),
            self.owner.to_cbor(),
            self.revision.to_cbor(),
            self.audience.to_cbor(),
            self.action.to_cbor(),
            self.resource.to_cbor(),
            Value::Unsigned(self.expires.as_secs()),
            Value::Bytes(self.operation.form()),
        ]);
        cbor::encode(&form, Limits::default()).map_err(|_| Error::Form)
    }

    /// The cost of the operation: the value of the cost field of its type, or `None`.
    fn cost(&self) -> Option<u64> {
        self.operation.cost().map(|(_, cost)| cost)
    }

    /// The request of the canonical form `form`, whose operation has a type with the descriptor `descriptor`
    /// ([`Type::descriptor`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Form`] for bytes that are not the canonical form of a request with a valid operation of a type with
    /// that descriptor.
    pub fn parse(form: &[u8], descriptor: &[u8]) -> Result<Self, Error> {
        let value = cbor::decode(form, Limits::default()).map_err(|_| Error::Form)?;
        let Value::Array(items) = &value else {
            return Err(Error::Form);
        };
        let [
            Value::Text(REQUEST_FORM),
            authority,
            agent,
            owner,
            revision,
            audience,
            action,
            resource,
            Value::Unsigned(expires),
            Value::Bytes(operation),
        ] = items.as_slice()
        else {
            return Err(Error::Form);
        };
        Ok(Self {
            authority: id(authority)?,
            agent: id(agent)?,
            owner: id(owner)?,
            revision: Stamp::from_cbor(revision).ok_or(Error::Form)?,
            audience: id(audience)?,
            action: id(action)?,
            resource: id(resource)?,
            expires: Duration::from_secs(*expires),
            operation: Operation::parse(operation, descriptor).ok_or(Error::Form)?,
        })
    }
}

/// A pending approval instance: its identity, its nonce, and its complete request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    /// The identity of the instance.
    pub id: InstanceId,
    /// The nonce of the instance.
    pub nonce: [u8; NONCE_BYTES],
    /// The complete request.
    pub request: Request,
    /// The slot of its agent that the instance holds, below [`PENDING_MAX`].
    slot: u8,
    /// The slot of its owner that the instance holds, below [`OWNER_PENDING_MAX`].
    owner_slot: u8,
}

impl Instance {
    /// The WebAuthn challenge of the instance ([`challenge`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of the request.
    ///
    /// # Errors
    ///
    /// The errors of [`Request::form`] and [`challenge`].
    pub fn challenge(&self) -> Result<[u8; 32], Error> {
        challenge(&self.id, &self.nonce, &self.request.form()?)
    }

    /// The record form `[form, id, nonce, slot, owner_slot, request, descriptor]`, or [`Error::Form`] if it is not within
    /// [`Limits::default`], which each read of it takes. The descriptor of the type makes the record whole, so the review
    /// shows the card that the request bound, also after a change of the declared types.
    fn record(&self) -> Result<Box<[u8]>, Error> {
        let form = self.request.form()?;
        let record = Value::Array(vec![
            Value::Text(PENDING_FORM),
            Value::Bytes(self.id.as_bytes()),
            Value::Bytes(&self.nonce),
            Value::Unsigned(self.slot.into()),
            Value::Unsigned(self.owner_slot.into()),
            Value::Bytes(&form),
            Value::Bytes(self.request.operation.operation_type().descriptor()),
        ]);
        let record = cbor::encode(&record, Limits::default()).map_err(|_| Error::Form)?;
        Ok(record.into_boxed_slice())
    }

    /// The instance of the record form `data`, or `None` for another form.
    fn parse(data: &[u8]) -> Option<Self> {
        let value = cbor::decode(data, Limits::default()).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(PENDING_FORM),
            Value::Bytes(id),
            Value::Bytes(nonce),
            Value::Unsigned(slot),
            Value::Unsigned(owner_slot),
            Value::Bytes(form),
            Value::Bytes(descriptor),
        ] = items.as_slice()
        else {
            return None;
        };
        Some(Self {
            id: InstanceId((*id).try_into().ok()?),
            nonce: (*nonce).try_into().ok()?,
            request: Request::parse(form, descriptor).ok()?,
            slot: slot_of(*slot)?,
            owner_slot: owner_slot_of(*owner_slot)?,
        })
    }
}

/// A one-use approval of an instance by its owner, as its commit records it: the receipt that binds the instance
/// identity, the nonce, and the digest that the assertion signed, with the algorithm of the passkey, the time of the
/// approval, and the possible-clone signal. Its operation names the type, the version, and the descriptor digest
/// ([`Operation::operation_type`]). An auditor with the operation and the descriptor calculates the digest again
/// ([`challenge`]), and renders the same card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    /// The approved instance: its identity, its nonce, and its complete request.
    pub instance: Instance,
    /// The digest that the assertion signed: the challenge of the instance.
    pub digest: [u8; 32],
    /// The algorithm of the passkey of the assertion.
    pub algorithm: Algorithm,
    /// The time of the approval, as the time since the Unix epoch in whole seconds.
    pub approved: Duration,
    /// The signature counter of the passkey did not advance: a cloned credential, a faulty authenticator, or two
    /// ceremonies out of order ([`Evidence::possible_clone`](crate::evidence::Evidence::possible_clone)). The audit
    /// action of the approval is then `rsauthnz:approval.approve.possible-clone`. The application decides the response,
    /// for example a refusal at the consumption.
    pub possible_clone: bool,
}

impl Approved {
    /// The record form `[form, id, nonce, slot, owner_slot, request, descriptor, digest, algorithm, approved,
    /// possible_clone]`, or
    /// [`Error::Form`] if it is not within [`Limits::default`].
    fn record(&self) -> Result<Box<[u8]>, Error> {
        let form = self.instance.request.form()?;
        let record = Value::Array(vec![
            Value::Text(APPROVED_FORM),
            Value::Bytes(self.instance.id.as_bytes()),
            Value::Bytes(&self.instance.nonce),
            Value::Unsigned(self.instance.slot.into()),
            Value::Unsigned(self.instance.owner_slot.into()),
            Value::Bytes(&form),
            Value::Bytes(self.instance.request.operation.operation_type().descriptor()),
            Value::Bytes(&self.digest),
            Value::Unsigned(self.algorithm.number()),
            Value::Unsigned(self.approved.as_secs()),
            Value::Bool(self.possible_clone),
        ]);
        let record = cbor::encode(&record, Limits::default()).map_err(|_| Error::Form)?;
        Ok(record.into_boxed_slice())
    }

    /// The approval of the record form `data`, or `None` for another form.
    fn parse(data: &[u8]) -> Option<Self> {
        let value = cbor::decode(data, Limits::default()).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(APPROVED_FORM),
            Value::Bytes(id),
            Value::Bytes(nonce),
            Value::Unsigned(slot),
            Value::Unsigned(owner_slot),
            Value::Bytes(form),
            Value::Bytes(descriptor),
            Value::Bytes(digest),
            Value::Unsigned(algorithm),
            Value::Unsigned(approved),
            Value::Bool(possible_clone),
        ] = items.as_slice()
        else {
            return None;
        };
        Some(Self {
            instance: Instance {
                id: InstanceId((*id).try_into().ok()?),
                nonce: (*nonce).try_into().ok()?,
                request: Request::parse(form, descriptor).ok()?,
                slot: slot_of(*slot)?,
                owner_slot: owner_slot_of(*owner_slot)?,
            },
            digest: (*digest).try_into().ok()?,
            algorithm: Algorithm::from_number(*algorithm)?,
            approved: Duration::from_secs(*approved),
            possible_clone: *possible_clone,
        })
    }
}

/// The status of an approval instance ([`Approvals::status`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The instance waits for the approval of its owner.
    Pending,
    /// The owner approved the instance, and no operation consumed the approval yet.
    Approved,
}

/// The consumption of an approval by the operation that it approved ([`Approvals::consume`]): the scope holds it, and
/// its proposal reads the approval and its slot at their versions and ends both ([`Granted::propose`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consumption {
    key: Key,
    version: AuthorityVersion,
    slot: (Key, AuthorityVersion),
    owner_slot: (Key, AuthorityVersion),
    retired: Dependency,
    expires: Duration,
}

impl Consumption {
    /// Adds to `proposal` the read of the approval and of its slots at their versions and of the retired set, the end of
    /// the approval and of its slots, and the end of the proposal at the end of the approval.
    pub(crate) fn apply(&self, proposal: &mut Proposal) -> Result<(), transition::Error> {
        proposal.read(Dependency::Version(self.key.clone(), self.version.clone()))?;
        for (slot, version) in [&self.slot, &self.owner_slot] {
            proposal.read(Dependency::Version(slot.clone(), version.clone()))?;
        }
        proposal.read(self.retired.clone())?;
        proposal.change(Change::End(self.key.clone()))?;
        for (slot, _) in [&self.slot, &self.owner_slot] {
            proposal.change(Change::End(slot.clone()))?;
        }
        proposal.until(self.expires);
        Ok(())
    }
}

/// The WebAuthn challenge of the instance `id` with the nonce `nonce` for the canonical request `request`
/// ([`Request::form`]): the SHA-256 digest of the canonical CBOR form `["rsauthnz.approval.challenge.1", id, nonce,
/// request]`. An auditor with the operation and the fields of the instance calculates it again.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of the request.
///
/// # Errors
///
/// [`Error::Form`] if the challenge form is not within [`Limits::default`]: the request is longer than any request
/// form.
pub fn challenge(id: &InstanceId, nonce: &[u8; NONCE_BYTES], request: &[u8]) -> Result<[u8; 32], Error> {
    let form = Value::Array(vec![
        Value::Text(CHALLENGE_FORM),
        Value::Bytes(id.as_bytes()),
        Value::Bytes(nonce),
        Value::Bytes(request),
    ]);
    let form = cbor::encode(&form, Limits::default()).map_err(|_| Error::Form)?;
    Ok(crypto::sha256(&form))
}

/// The operation approvals of the grants of one authority.
#[derive(Clone, Debug)]
pub struct Approvals {
    grants: Grants,
}

impl Approvals {
    /// The approvals of the grants `grants`. The limits of the grants bound each proposal.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn new(grants: Grants) -> Self {
        Self { grants }
    }

    /// Proposes a pending instance of the approval of the typed operation `operation` of `granted`, which ends
    /// `lifetime` after `now`, or at the end of the scope when that is earlier. [`Operation::new`] checked each value
    /// against its kind. For a permission with a budget, the cost of the operation is the value of the cost field of its
    /// type, whose unit is the unit of the budget. The checks of the bounds come first, before any read or digest. Then
    /// the request reads the cool-down record of the agent, and it refuses before the end of a cool-down. It reads the
    /// [`PENDING_MAX`] slots of the agent and the [`OWNER_PENDING_MAX`] slots of its owner, and the instance takes a
    /// free one of each at random, so two concurrent requests seldom take the same slot. The instance has a new random
    /// identity and nonce from `random`. The proposal reads the identity of the agent, its grant, and the policy version
    /// of the scope ([`Granted::propose`]), so a revocation or a change of the grant before the commit refuses it. It
    /// reads the absence of both slots and writes them, so a concurrent request that took a slot makes the commit
    /// conflict: the agent never holds more than [`PENDING_MAX`] instances, and the owner never more than
    /// [`OWNER_PENDING_MAX`]. It reads the cool-down record at its version, or its absence, so a denial that commits
    /// first makes it conflict. Its audit names the agent as the actor, its owner, and the action
    /// `rsauthnz:approval.request`. Commit the proposal with the plan; the instance serves only after the accepted
    /// commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The checks of the bounds, one keyed read,
    /// one read of the [`PENDING_MAX`] slots of the agent, one read of the [`OWNER_PENDING_MAX`] slots of the owner,
    /// and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Cost`] for a permission with a budget and a type with no cost field, or with a cost field of another
    /// unit. [`Error::NotRequired`] if the operation needs no approval: the permission has no mark, or the cost is not
    /// over its threshold. [`Error::Lifetime`] for a lifetime that is zero or longer than [`LIFETIME_MAX`].
    /// [`Error::Expired`] if the scope ends at or before `now`. [`Error::CoolDown`] before the end of the cool-down after
    /// a denial of an instance of the agent. [`Error::Pending`] if the agent holds [`PENDING_MAX`] instances, and
    /// [`Error::OwnerPending`] if its owner holds [`OWNER_PENDING_MAX`]. [`Error::Form`] for a request with no record within [`Limits::default`], such as one with identifiers
    /// that are too long. [`Error::Time`] for a reading with no bound, [`Error::Transition`] for the proposal, and
    /// [`Failure::Store`] if a read fails.
    pub async fn request<S: Store>(
        &self,
        store: &mut S,
        granted: &Granted,
        operation: &Operation,
        lifetime: Duration,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Instance), Failure<S::Error>> {
        let cost = match granted.budget() {
            Some(budget) => {
                let (unit, cost) = operation.cost().ok_or(Error::Cost)?;
                (*unit == budget.unit).ok_or(Error::Cost)?;
                Some(cost)
            }
            None => None,
        };
        granted.approval().needs(cost).ok_or(Error::NotRequired)?;
        (!lifetime.is_zero() && lifetime <= LIFETIME_MAX).ok_or(Error::Lifetime)?;
        let latest = now.latest().map_err(Error::Time)?;
        (latest < granted.deadline()).ok_or(Error::Expired)?;
        let expires = now.estimate().saturating_add(lifetime).min(granted.deadline());
        let expires = Duration::from_secs(expires.as_secs());
        let cool_key = self.cool_down_key(granted.agent());
        let cooling = match store.read(&cool_key).await.map_err(Failure::Store)? {
            Some(record) => {
                let until = cool_down_end(&record.data).ok_or(Error::Record)?;
                (latest >= until).ok_or(Error::CoolDown(until))?;
                Dependency::Version(cool_key, record.version)
            }
            None => Dependency::Absent(cool_key),
        };
        let agent_slots = core::array::from_fn(|slot| self.slot_key(granted.agent(), slot_index(slot)));
        let slot = free::<S, PENDING_MAX>(store, agent_slots, random)
            .await
            .map_err(Failure::Store)?
            .ok_or(Error::Pending)?;
        let owner_slots = core::array::from_fn(|slot| self.owner_slot_key(granted.owner(), slot_index(slot)));
        let owner_slot = free::<S, OWNER_PENDING_MAX>(store, owner_slots, random)
            .await
            .map_err(Failure::Store)?
            .ok_or(Error::OwnerPending)?;
        let instance = Instance {
            id: InstanceId(draw(random)),
            nonce: draw(random),
            slot,
            owner_slot,
            request: Request {
                authority: self.grants.authority.clone(),
                agent: granted.agent().clone(),
                owner: granted.owner().clone(),
                revision: granted.revision(),
                audience: granted.audience().clone(),
                action: granted.action().clone(),
                resource: granted.resource().clone(),
                expires,
                operation: operation.clone(),
            },
        };
        let key = self.key(&instance.id);
        let slot = self.slot_key(granted.agent(), slot);
        let owner_slot = self.owner_slot_key(granted.owner(), owner_slot);
        let action = Id::new("rsauthnz", REQUEST_ACTION).expect("the action is a valid identifier");
        let request = Value::Bytes(instance.id.as_bytes());
        let mut proposal = granted
            .proposal(OperationId::random(random), action, request, now)
            .map_err(Error::Transition)?;
        proposal.read(cooling).map_err(Error::Transition)?;
        let data = instance.record()?;
        let writes = [
            (key, self.version(1, &data), data),
            (slot, self.slot_version(&instance.id), slot_record(&instance.id)),
            (
                owner_slot,
                self.owner_slot_version(&instance.id),
                owner_slot_record(&instance.id),
            ),
        ];
        for (key, version, data) in writes {
            proposal
                .read(Dependency::Absent(key.clone()))
                .map_err(Error::Transition)?;
            let write = Change::Write {
                key,
                version,
                end: Some(expires),
                data,
            };
            proposal.change(write).map_err(Error::Transition)?;
        }
        proposal.until(expires);
        Ok((proposal, Plan::default(), instance))
    }

    /// The pending instance `id` at `now`, for the approval page of its owner: its card shows the operation, and the page
    /// takes the challenge for the assertion.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Instance`] if the store holds no pending instance `id`: no commit wrote it, its approval consumed it,
    /// or a restore ended it. [`Error::Expired`] at or after its end, [`Error::Time`] for a reading with no bound,
    /// [`Error::Record`] for a record with no valid form, and [`Failure::Store`] if the read fails.
    pub async fn instance<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        now: Reading,
    ) -> Result<Instance, Failure<S::Error>> {
        let latest = now.latest().map_err(Error::Time)?;
        let record = store.read(&self.key(id)).await.map_err(Failure::Store)?;
        let instance = pending(&record.ok_or(Error::Instance)?)?;
        (instance.id == *id && instance.request.authority == self.grants.authority).ok_or(Error::Record)?;
        (latest < instance.request.expires).ok_or(Error::Expired)?;
        Ok(instance)
    }

    /// Proposes the approval of the pending instance `id` by its owner with the passkey assertion `assertion` of the
    /// relying party `rp`, at `now`. In order: the instance is pending and did not end. The assertion is over the
    /// challenge of the instance, of the origin of `rp`, by a passkey of the owner of the instance with user
    /// verification, and its algorithm is not retired. The agent and its grant are current: the revision of the
    /// request, its deadline, its audience, and the permission with the approval mark. `policy` is at the version of
    /// the grant and permits the owner the action on the resource now.
    ///
    /// One commit consumes the pending instance and records the one-use approval of its digest, at the key of the
    /// instance, until the end of the instance. Its proposal reads the instance, the identity of the agent, the grant,
    /// the policy version, the account revision of the owner, the credential record, and the retired set, so a change
    /// of each before the commit refuses it. It writes the credential record when its counter advances. Its operation
    /// identity is a digest of the instance identity, so two approvals of one instance commit at most once, and a server
    /// looks up a lost reply by it. Its audit names the owner and the request `[id, nonce, digest]`, with the action
    /// `rsauthnz:approval.approve`, or `rsauthnz:approval.approve.possible-clone` when the signature counter of the
    /// passkey did not advance. The receipt ([`Approved`]) is valid only after the accepted commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check of the passkey, the reads of the
    /// instance, of the account revision, of the credential and the retired set, of the identity and the grant, one
    /// policy decision, and the commit.
    ///
    /// # Errors
    ///
    /// - [`Error::Instance`] if no pending instance has the identity: no commit wrote it, an approval consumed it, or a
    ///   restore ended it. [`Error::Expired`] at or after its end.
    /// - [`Error::Passkey`] for each refusal of the assertion: [`passkey::Error::Challenge`] for an assertion over
    ///   another challenge, also of another instance with an identical operation, and
    ///   [`passkey::Error::UserVerification`] with no user verification. [`Error::Owner`] for a passkey of another
    ///   account.
    /// - [`Error::Grant`] with [`grant::Error::NotEnrolled`] or [`grant::Error::NoGrant`] after a revocation,
    ///   [`grant::Error::Revision`] after a change of the grant, [`grant::Error::Expired`] after its deadline,
    ///   [`grant::Error::Audience`] and [`grant::Error::Permission`] for an audience or a marked permission that the
    ///   grant no longer names, [`grant::Error::Policy`] for another policy version, and [`grant::Error::Authority`] if
    ///   the owner does not hold the permission now.
    /// - [`Error::Record`] for a record with no valid form, [`Error::Time`] for a reading with no bound,
    ///   [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the relying party, the instance, the assertion, the policy, the time, and the driver are each one input of one approval"
    )]
    pub async fn approve<S: Store>(
        &self,
        store: &mut S,
        rp: &RelyingParty,
        id: &InstanceId,
        assertion: &Assertion,
        policy: &(impl Policy + ?Sized),
        now: Reading,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Approved), Failure<S::Error>> {
        let (authority, limits) = (&self.grants.authority, self.grants.limits);
        let latest = now.latest().map_err(Error::Time)?;
        let key = self.key(id);
        let pending = store.read(&key).await.map_err(Failure::Store)?;
        let pending = pending.ok_or(Error::Instance)?;
        let instance = self::pending(&pending)?;
        (instance.id == *id && instance.request.authority == *authority).ok_or(Error::Record)?;
        let request = &instance.request;
        (latest < request.expires).ok_or(Error::Expired)?;
        let digest = instance.challenge()?;
        let asserted = rp
            .assert(store, assertion, &digest, now)
            .await
            .map_err(|failure| match failure {
                crate::store::Failure::Refused(error) => Failure::Refused(Error::Passkey(error)),
                crate::store::Failure::Store(error) => Failure::Store(error),
            })?;
        let evidence = asserted.evidence();
        let verified = evidence.user_verified();
        verified.ok_or(Error::Passkey(passkey::Error::UserVerification))?;
        let possible_clone = evidence.possible_clone();
        (*asserted.account() == request.owner).ok_or(Error::Owner)?;
        let identity_key = self.grants.agents.identity_key(&request.agent);
        let grant_key = grant::key(authority, &request.owner, &request.agent);
        let anchor_key = self.grants.agents.anchor_key(&request.owner);
        let asked = authz::Request {
            principal: &Principal::Human(request.owner.clone()),
            action: &request.action,
            resource: &request.resource,
        };
        let joined = [&identity_key, &grant_key, &anchor_key];
        let ([identity, record, anchor], decision) = authz::decide(store, policy, &asked, joined).await?;
        let identity = identity.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let current = Identity::parse(&request.agent, &identity, limits).ok_or(Error::Record)?;
        (current.owner == request.owner).ok_or(Error::Grant(grant::Error::Owner))?;
        // The one stop of the owner ended the anchor record that the identity binds.
        current
            .anchored(anchor.as_ref())
            .ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let anchor = anchor.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let record = record.ok_or(Error::Grant(grant::Error::NoGrant))?;
        let grant = Grant::parse(&record, limits)
            .filter(|grant| grant.agent == request.agent && grant.owner == request.owner)
            .ok_or(Error::Record)?;
        self.current(&grant, request, latest)?;
        (*decision.version == grant.policy).ok_or(Error::Grant(grant::Error::Policy))?;
        let permitted = decision.expires(&asked, latest).is_some();
        permitted.ok_or(Error::Grant(grant::Error::Authority))?;
        let approved = Approved {
            digest,
            algorithm: asserted.algorithm(),
            approved: Duration::from_secs(now.estimate().as_secs()),
            possible_clone,
            instance: instance.clone(),
        };
        let action = if possible_clone {
            APPROVE_CLONE_ACTION
        } else {
            APPROVE_ACTION
        };
        let audit = Audit {
            actor: Principal::Human(request.owner.clone()),
            action: Id::new("rsauthnz", action).expect("each action is a valid identifier"),
            time: now,
        };
        let value = Value::Array(vec![
            Value::Bytes(id.as_bytes()),
            Value::Bytes(&instance.nonce),
            Value::Bytes(&digest),
        ]);
        let mut proposal = Proposal::new(self.operation(id), audit, &value, limits).map_err(Error::Transition)?;
        [
            Dependency::Version(key.clone(), pending.version),
            Dependency::Version(identity_key, identity.version),
            Dependency::Version(anchor_key, anchor.version),
            Dependency::Version(grant_key, record.version),
            Dependency::Policy(grant.policy.clone()),
        ]
        .into_iter()
        .chain(authz::dependencies(&decision.reads))
        .try_for_each(|read| proposal.read(read))
        .map_err(Error::Transition)?;
        asserted.propose(rp, &mut proposal, driver).map_err(Error::Passkey)?;
        let data = approved.record()?;
        proposal
            .change(Change::Write {
                key,
                version: self.version(2, &data),
                end: Some(request.expires),
                data,
            })
            .map_err(Error::Transition)?;
        proposal.until(request.expires.min(grant.deadline));
        Ok((proposal, Plan::default(), approved))
    }

    /// Proposes the denial of the pending instance `id` by its owner `owner`, at `now`. One commit writes the denial at
    /// the key of the instance until its end, ends its slots, and writes the cool-down record of its agent until
    /// [`COOL_DOWN`] after `now`. Its proposal reads the instance and its slots at their versions, so an approval and a
    /// denial of one instance commit at most once together, and the cool-down record at its version, or its absence.
    /// Its operation identity is a digest of the instance identity, so a server looks up a lost reply by it. Its audit
    /// names the owner and the instance, with the action `rsauthnz:approval.deny`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Two keyed reads and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Instance`] if no pending instance has the identity: no commit wrote it, an approval ended it, or a
    /// restore ended it. [`Error::Denied`] if its owner denied it already, [`Error::Expired`] at or after its end, and
    /// [`Error::Owner`] if `owner` is not its owner. [`Error::Record`] for a record with no valid form, [`Error::Time`]
    /// for a reading with no bound, [`Error::Transition`] for the proposal, and [`Failure::Store`] if the read fails.
    pub async fn deny<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        id: &InstanceId,
        now: Reading,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let latest = now.latest().map_err(Error::Time)?;
        let key = self.key(id);
        let record = store.read(&key).await.map_err(Failure::Store)?;
        let record = record.ok_or(Error::Instance)?;
        let instance;
        let asked = Asked::parse(&record.data, self.grants.limits);
        let (agent, pending_owner, slot, owner_slot, expires) = match &asked {
            Some(asked) => (asked.id == *id).then(|| asked.holder()).ok_or(Error::Record)?,
            None => {
                instance = pending(&record)?;
                let request = &instance.request;
                (instance.id == *id && request.authority == self.grants.authority).ok_or(Error::Record)?;
                let held = (&request.agent, &request.owner, instance.slot, instance.owner_slot);
                (held.0, held.1, held.2, held.3, request.expires)
            }
        };
        (pending_owner == owner).ok_or(Error::Owner)?;
        (latest < expires).ok_or(Error::Expired)?;
        let cool_key = self.cool_down_key(agent);
        let cooling = store.read(&cool_key).await.map_err(Failure::Store)?;
        let audit = Audit {
            actor: Principal::Human(owner.clone()),
            action: Id::new("rsauthnz", DENY_ACTION).expect("the action is a valid identifier"),
            time: now,
        };
        let value = Value::Bytes(id.as_bytes());
        let mut proposal =
            Proposal::new(self.denial(id), audit, &value, self.grants.limits).map_err(Error::Transition)?;
        let slots = [
            (self.slot_key(agent, slot), self.slot_version(id)),
            (self.owner_slot_key(owner, owner_slot), self.owner_slot_version(id)),
        ];
        let cooled = match cooling {
            Some(cooling) => Dependency::Version(cool_key.clone(), cooling.version),
            None => Dependency::Absent(cool_key.clone()),
        };
        let slot_reads = slots
            .iter()
            .map(|(slot, version)| Dependency::Version(slot.clone(), version.clone()));
        [Dependency::Version(key.clone(), record.version), cooled]
            .into_iter()
            .chain(slot_reads)
            .try_for_each(|read| proposal.read(read))
            .map_err(Error::Transition)?;
        let denied = denied_record(id);
        let until = Duration::from_secs(now.estimate().saturating_add(COOL_DOWN).as_secs());
        let cool = cool_down_record(id, until);
        let changes = [
            Change::Write {
                key,
                version: self.version(3, &denied),
                end: Some(expires),
                data: denied,
            },
            Change::Write {
                key: cool_key,
                version: self.version(1, &cool),
                end: Some(until),
                data: cool,
            },
        ];
        let ends = slots.into_iter().map(|(slot, _)| Change::End(slot));
        changes
            .into_iter()
            .chain(ends)
            .try_for_each(|change| proposal.change(change))
            .map_err(Error::Transition)?;
        proposal.until(expires);
        Ok((proposal, Plan::default()))
    }

    /// The approval of the instance `id` at `now`, for its consumption with the operation. The check reads the retired
    /// set of the authority in the same store call: an approval whose passkey has a retired algorithm refuses, unless
    /// the retirement names a time of compromise after the approval.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of two keys.
    ///
    /// # Errors
    ///
    /// [`Error::Approval`] if the store holds no approval of the instance: it is still pending, no commit wrote it, its
    /// consumption ended it, or a restore ended it. [`Error::Expired`] at or after its end, [`Error::Retired`] for a
    /// retired algorithm of its passkey, [`Error::Record`] for a record with no valid form, [`Error::Time`] for a
    /// reading with no bound, and [`Failure::Store`] if the read fails.
    pub async fn approved<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        now: Reading,
    ) -> Result<Approved, Failure<S::Error>> {
        Ok(self.read(store, id, now).await?.0)
    }

    /// The status of the instance `id` at `now`, for the agent that waits for the approval of its owner. The identity of
    /// an instance is a capability for its status: it has [`INSTANCE_BYTES`] random bytes, which only the agent and the
    /// owner know, and the status tells nothing else.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of [`Self::approved`], and for a pending
    /// instance the read of [`Self::instance`].
    ///
    /// # Errors
    ///
    /// [`Error::Instance`] if the store holds no instance `id`: no commit wrote it, a consumption or its end ended it,
    /// or a restore ended it. [`Error::Denied`] if its owner denied it, [`Error::Expired`] at or after its end. The
    /// other errors of [`Self::approved`].
    pub async fn status<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        now: Reading,
    ) -> Result<Status, Failure<S::Error>> {
        match self.read(store, id, now).await {
            Ok(_) => Ok(Status::Approved),
            Err(Failure::Refused(Error::Approval)) => self.instance(store, id, now).await.map(|_| Status::Pending),
            Err(failure) => Err(failure),
        }
    }

    /// The checks of [`Self::approved`], with the approval record and the read of the retired set.
    async fn read<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        now: Reading,
    ) -> Result<(Approved, Record, Dependency), Failure<S::Error>> {
        let latest = now.latest().map_err(Error::Time)?;
        let retired_key = retire::key(&self.grants.authority);
        let [record, retired] = store
            .read_keys([&self.key(id), &retired_key])
            .await
            .map_err(Failure::Store)?;
        let record = record.ok_or(Error::Approval)?;
        let approved = Approved::parse(&record.data).ok_or_else(|| {
            if Instance::parse(&record.data).is_some() {
                Error::Approval
            } else if denied(&record.data) {
                Error::Denied
            } else {
                Error::Record
            }
        })?;
        let request = &approved.instance.request;
        (approved.instance.id == *id && request.authority == self.grants.authority).ok_or(Error::Record)?;
        (latest < request.expires).ok_or(Error::Expired)?;
        let retired = retire::read(retired.as_ref(), self.grants.limits).map_err(|_| Error::Record)?;
        retired
            .check(approved.algorithm, Some(approved.approved))
            .map_err(Error::Retired)?;
        Ok((approved, record, retired.dependency(retired_key)))
    }

    /// Consumes the approval of the instance `id` with the operation of `scope`, whose typed operation is `operation`:
    /// the route builds it from its own inputs. For a permission with a budget, charge the cost of the operation first
    /// ([`Operation::cost`], [`Granted::charge`]). The check reads the approval and the retired set in one store call. The
    /// approval must be of the agent, the owner, the revision of the grant, the audience, and the action on the
    /// resource of the scope, and the digest of its request with `operation` must be the approved digest. So a changed
    /// value, type, version, or label refuses. Then the scope holds the consumption, and its proposal ([`Granted::propose`]) reads the approval at its
    /// version and ends it with the changes of the operation, in one commit. So a second consumption, also at the same
    /// time, conflicts, and a crash before the commit leaves the approval and no operation.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of two keys and one SHA-256 digest of the
    /// request.
    ///
    /// # Errors
    ///
    /// [`Error::Cost`] for a permission with a budget whose scope holds no charge of the cost of `operation` in the
    /// unit of the budget. [`Error::NotRequired`] if the operation needs no approval ([`Granted::needs_approval`]).
    /// The errors of [`Self::approved`]. [`Error::Operation`] if the operation is not the approved one: another agent,
    /// owner, audience, action, resource, type, version, label, or value. [`Error::Grant`] with
    /// [`grant::Error::Revision`] for another revision of the grant.
    pub async fn consume<S: Store>(
        &self,
        store: &mut S,
        scope: &mut Granted,
        id: &InstanceId,
        operation: &Operation,
        now: Reading,
    ) -> Result<(), Failure<S::Error>> {
        if let Some(budget) = scope.budget() {
            let charged = operation
                .cost()
                .filter(|(unit, _)| **unit == budget.unit)
                .map(|(_, cost)| cost);
            (charged.is_some() && charged == scope.cost()).ok_or(Error::Cost)?;
        }
        scope.needs_approval().ok_or(Error::NotRequired)?;
        let (approved, record, retired) = self.read(store, id, now).await?;
        let request = &approved.instance.request;
        let same = request.agent == *scope.agent()
            && request.owner == *scope.owner()
            && request.audience == *scope.audience()
            && request.action == *scope.action()
            && request.resource == *scope.resource();
        same.ok_or(Error::Operation)?;
        (request.revision == scope.revision()).ok_or(Error::Grant(grant::Error::Revision))?;
        let executed = Request {
            operation: operation.clone(),
            ..request.clone()
        };
        let digest = challenge(id, &approved.instance.nonce, &executed.form()?)?;
        (digest == approved.digest).ok_or(Error::Operation)?;
        scope.consumption = Some(Consumption {
            key: self.key(id),
            version: record.version,
            slot: (
                self.slot_key(&request.agent, approved.instance.slot),
                self.slot_version(id),
            ),
            owner_slot: (
                self.owner_slot_key(&request.owner, approved.instance.owner_slot),
                self.owner_slot_version(id),
            ),
            retired,
            expires: request.expires,
        });
        Ok(())
    }

    /// Checks that `grant` is still the grant of `request` at `latest`, and that it marks the permission of `request`.
    fn current(&self, grant: &Grant, request: &Request, latest: Duration) -> Result<(), Error> {
        (grant.revision == request.revision).ok_or(Error::Grant(grant::Error::Revision))?;
        (latest < grant.deadline).ok_or(Error::Grant(grant::Error::Expired))?;
        let audience = grant.audiences.contains(&request.audience);
        audience.ok_or(Error::Grant(grant::Error::Audience))?;
        let marked = grant.permissions.iter().any(|permission| {
            permission.resource == request.resource
                && permission.action == request.action
                && permission.approval.needs(request.cost())
        });
        marked.ok_or(Error::Grant(grant::Error::Permission))
    }

    /// The operation identity of the approval of the instance `id`: the SHA-256 digest of
    /// `["rsauthnz.approval.operation.1", authority, id]`.
    fn operation(&self, id: &InstanceId) -> OperationId {
        let form = Value::Array(vec![
            Value::Text(OPERATION_FORM),
            self.grants.authority.to_cbor(),
            Value::Bytes(id.as_bytes()),
        ]);
        let form = cbor::encode(&form, Limits::FORM).expect("the form has no map and no simple value");
        OperationId::new(&crypto::sha256(&form)).expect("a digest of 32 bytes is a valid operation identity")
    }

    /// The key of the instance `id`: [`Kind::Approval`] with the SHA-256 digest of `["rsauthnz.approval.pending.3",
    /// authority, id]`.
    fn key(&self, id: &InstanceId) -> Key {
        let form = Value::Array(vec![
            Value::Text(PENDING_FORM),
            self.grants.authority.to_cbor(),
            Value::Bytes(id.as_bytes()),
        ]);
        let form = cbor::encode(&form, Limits::FORM).expect("the key form has no map and no simple value");
        Kind::Approval
            .key(&crypto::sha256(&form))
            .expect("a key of 33 bytes is valid")
    }

    /// The key of the slot `slot` of the pending instances of `agent`: [`Kind::Approval`] with the SHA-256 digest of
    /// `["rsauthnz.approval.slot.1", authority, agent, slot]`. A restore ends it with the other records of the kind.
    fn slot_key(&self, agent: &Id<Agent>, slot: u8) -> Key {
        let form = Value::Array(vec![
            Value::Text(SLOT_FORM),
            self.grants.authority.to_cbor(),
            agent.to_cbor(),
            Value::Unsigned(slot.into()),
        ]);
        let form = cbor::encode(&form, Limits::FORM).expect("the key form has no map and no simple value");
        Kind::Approval
            .key(&crypto::sha256(&form))
            .expect("a key of 33 bytes is valid")
    }

    /// The version of the slot record of the instance `id`. A consumption computes it again from the instance.
    fn slot_version(&self, id: &InstanceId) -> AuthorityVersion {
        self.version(1, &slot_record(id))
    }

    /// The key of the slot `slot` of the pending instances of `owner`, across its agents: [`Kind::Approval`] with the
    /// SHA-256 digest of `["rsauthnz.approval.owner-slot.1", authority, owner, slot]`.
    fn owner_slot_key(&self, owner: &Id<Human>, slot: u8) -> Key {
        let form = Value::Array(vec![
            Value::Text(OWNER_SLOT_FORM),
            self.grants.authority.to_cbor(),
            owner.to_cbor(),
            Value::Unsigned(slot.into()),
        ]);
        let form = cbor::encode(&form, Limits::FORM).expect("the key form has no map and no simple value");
        Kind::Approval
            .key(&crypto::sha256(&form))
            .expect("a key of 33 bytes is valid")
    }

    /// The version of the slot record of the instance `id` in the slots of its owner.
    fn owner_slot_version(&self, id: &InstanceId) -> AuthorityVersion {
        self.version(1, &owner_slot_record(id))
    }

    /// The key of the cool-down record of `agent`: [`Kind::Approval`] with the SHA-256 digest of
    /// `["rsauthnz.approval.cool-down.1", authority, agent]`. A restore ends it with the other records of the kind.
    fn cool_down_key(&self, agent: &Id<Agent>) -> Key {
        let form = Value::Array(vec![
            Value::Text(COOL_DOWN_FORM),
            self.grants.authority.to_cbor(),
            agent.to_cbor(),
        ]);
        let form = cbor::encode(&form, Limits::FORM).expect("the key form has no map and no simple value");
        Kind::Approval
            .key(&crypto::sha256(&form))
            .expect("a key of 33 bytes is valid")
    }

    /// The operation identity of the denial of the instance `id`: the SHA-256 digest of
    /// `["rsauthnz.approval.denied.1", authority, id]`. It differs from the identity of its approval, so the lookup of a
    /// lost reply gives the outcome of the operation that the server sent.
    fn denial(&self, id: &InstanceId) -> OperationId {
        let form = Value::Array(vec![
            Value::Text(DENIED_FORM),
            self.grants.authority.to_cbor(),
            Value::Bytes(id.as_bytes()),
        ]);
        let form = cbor::encode(&form, Limits::FORM).expect("the form has no map and no simple value");
        OperationId::new(&crypto::sha256(&form)).expect("a digest of 32 bytes is a valid operation identity")
    }

    /// The version `count` of the record `data`: the count, then the digest of the record. Thus each version is
    /// unique.
    fn version(&self, count: u64, data: &[u8]) -> AuthorityVersion {
        let digest = crypto::sha256(data);
        AuthorityVersion::new(
            self.grants.authority.clone(),
            &[count.to_be_bytes().as_slice(), &digest].concat(),
        )
        .expect("a coordinate of 40 bytes is valid")
    }
}

/// The pending instance of the approval record `record`: [`Error::Instance`] for an approval, which consumed the
/// instance, [`Error::Denied`] for a denial, and [`Error::Record`] for another form.
fn pending(record: &Record) -> Result<Instance, Error> {
    Instance::parse(&record.data).ok_or_else(|| {
        if Approved::parse(&record.data).is_some() {
            Error::Instance
        } else if denied(&record.data) {
            Error::Denied
        } else if ask::is_ask(&record.data) {
            Error::Instance
        } else {
            Error::Record
        }
    })
}

/// The record of the denial of the instance `id`: `["rsauthnz.approval.denied.1", id]`.
fn denied_record(id: &InstanceId) -> Box<[u8]> {
    let form = Value::Array(vec![Value::Text(DENIED_FORM), Value::Bytes(id.as_bytes())]);
    let form = cbor::encode(&form, Limits::FORM).expect("the denial form has no map and no simple value");
    form.into_boxed_slice()
}

/// Whether `data` is the record of a denial.
fn denied(data: &[u8]) -> bool {
    let Ok(Value::Array(items)) = cbor::decode(data, Limits::FORM) else {
        return false;
    };
    matches!(items.as_slice(), [Value::Text(DENIED_FORM), Value::Bytes(_)])
}

/// The cool-down record of an agent after the denial of the instance `id`, until `until` in whole seconds:
/// `["rsauthnz.approval.cool-down.1", id, until]`.
fn cool_down_record(id: &InstanceId, until: Duration) -> Box<[u8]> {
    let form = Value::Array(vec![
        Value::Text(COOL_DOWN_FORM),
        Value::Bytes(id.as_bytes()),
        Value::Unsigned(until.as_secs()),
    ]);
    let form = cbor::encode(&form, Limits::FORM).expect("the cool-down form has no map and no simple value");
    form.into_boxed_slice()
}

/// The end of the cool-down record `data`, or `None` for another form.
fn cool_down_end(data: &[u8]) -> Option<Duration> {
    let Ok(Value::Array(items)) = cbor::decode(data, Limits::FORM) else {
        return None;
    };
    let [Value::Text(COOL_DOWN_FORM), Value::Bytes(_), Value::Unsigned(until)] = items.as_slice() else {
        return None;
    };
    Some(Duration::from_secs(*until))
}

/// The slot record of the instance `id` in the slots of its owner: `["rsauthnz.approval.owner-slot.1", id]`.
fn owner_slot_record(id: &InstanceId) -> Box<[u8]> {
    let form = Value::Array(vec![Value::Text(OWNER_SLOT_FORM), Value::Bytes(id.as_bytes())]);
    let form = cbor::encode(&form, Limits::FORM).expect("the slot form has no map and no simple value");
    form.into_boxed_slice()
}

/// A free slot of `keys`, or `None`: the first free one from a random start. One read takes each key. The commit reads
/// the absence of the slot again.
async fn free<S: Store, const N: usize>(
    store: &mut S,
    keys: [Key; N],
    random: &mut ChaCha20Rng,
) -> Result<Option<u8>, S::Error> {
    let free = store.read_keys(keys.each_ref()).await?.map(|record| record.is_none());
    let start = usize::from(draw::<1>(random)[0]);
    Ok((0..N)
        .map(|step| (start + step) % N)
        .find(|&slot| free[slot])
        .map(slot_index))
}

/// The slot record of the instance `id`: `["rsauthnz.approval.slot.1", id]`.
fn slot_record(id: &InstanceId) -> Box<[u8]> {
    let form = Value::Array(vec![Value::Text(SLOT_FORM), Value::Bytes(id.as_bytes())]);
    let form = cbor::encode(&form, Limits::FORM).expect("the slot form has no map and no simple value");
    form.into_boxed_slice()
}

/// The slot `slot` below [`PENDING_MAX`] as its byte.
fn slot_index(slot: usize) -> u8 {
    u8::try_from(slot).expect("a slot is below PENDING_MAX, at most 256")
}

/// The slot of the record value `slot`, or `None` at or above [`PENDING_MAX`].
fn slot_of(slot: u64) -> Option<u8> {
    u8::try_from(slot).ok().filter(|&slot| usize::from(slot) < PENDING_MAX)
}

/// The slot of an owner of the record value `slot`, or `None` at or above [`OWNER_PENDING_MAX`].
fn owner_slot_of(slot: u64) -> Option<u8> {
    u8::try_from(slot)
        .ok()
        .filter(|&slot| usize::from(slot) < OWNER_PENDING_MAX)
}

/// The identifier of the CBOR value `value`, or [`Error::Form`].
fn id<K: crate::id::Kind>(value: &Value<'_>) -> Result<Id<K>, Error> {
    Id::from_cbor(value).map_err(|_| Error::Form)
}

/// `N` random bytes of `random`.
fn draw<const N: usize>(random: &mut ChaCha20Rng) -> [u8; N] {
    let mut bytes = [0; N];
    random.fill_bytes(&mut bytes);
    bytes
}

/// The cause of a refused operation of approval. No error holds a value of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The operation needs no approval: the permission has no mark, or the cost is not over its threshold. The
    /// operation runs with its scope alone.
    NotRequired,
    /// For a permission with a budget: the type of the operation has no cost field, or one of another unit than the
    /// budget, or the scope holds no charge of the cost of the operation ([`Granted::charge`]).
    Cost,
    /// No declared type has the identifier and the version of a request, or two declarations of an
    /// [`Auth`](crate::auth::Auth) have them.
    Type,
    /// The value at this index is missing, extra, or outside the kind of its field ([`Operation::new`]).
    Value(u8),
    /// The lifetime is zero or longer than [`LIFETIME_MAX`].
    Lifetime,
    /// The reason of a grant request is empty, longer than [`TEXT_BYTES_MAX`], or fails the
    /// [text check](crate::text::check).
    Reason,
    /// The grant of an approval names an audience or a permission that its request does not name, or a later deadline.
    Wider,
    /// The bytes are not the canonical form of a request, an operation is longer than [`OPERATION_BYTES_MAX`], or a
    /// request or its record has no form within [`Limits::default`], such as for identifiers that are too long.
    Form,
    /// No pending instance has the identity, or its text is not of its form. The agent asks again.
    Instance,
    /// The end of the instance or of the scope passed. The agent asks again.
    Expired,
    /// The agent holds [`PENDING_MAX`] instances. Each ends at its consumption, its denial, or its end, and then the
    /// agent asks again.
    Pending,
    /// The owner holds [`OWNER_PENDING_MAX`] instances across its agents. Each ends at its consumption, its denial, or
    /// its end, and then the agent asks again.
    OwnerPending,
    /// The owner denied the instance. The agent stops this operation.
    Denied,
    /// The owner denied an instance of the agent, and each new request of the agent refuses until this time, as the
    /// time since the Unix epoch in whole seconds ([`COOL_DOWN`]).
    CoolDown(Duration),
    /// The store holds no approval of the instance: it is still pending, its consumption ended it, or a restore ended
    /// it.
    Approval,
    /// The operation is not the operation of the approval: another agent, owner, audience, action, resource, type,
    /// version, label, or value.
    Operation,
    /// The passkey assertion refuses. The error gives the recovery.
    Passkey(passkey::Error),
    /// The passkey, or the session of a review or an approval through an [`Auth`](crate::auth::Auth), is of another
    /// account than the owner of the instance.
    Owner,
    /// The grant of the instance is not current, or the owner does not hold the permission now. The error gives the
    /// cause.
    Grant(grant::Error),
    /// The authority retired the algorithm of the passkey of the approval after its time of compromise.
    Retired(Primitive),
    /// A record has no valid form. Restore the store from a snapshot.
    Record,
    /// The reading of the time has no bound. Use a reading with a bound.
    Time(TimeError),
    /// The proposal refuses. The error gives the recovery.
    Transition(transition::Error),
}

impl Recover for Error {
    /// [`Recovery::Restart`] for an instance that ended, and for an agent that holds each slot: the agent asks again.
    /// The recovery of the proposal after [`Error::Transition`].
    fn recovery(&self) -> Recovery {
        match self {
            Self::Instance
            | Self::Expired
            | Self::Pending
            | Self::OwnerPending
            | Self::CoolDown(_)
            | Self::Approval => Recovery::Restart,
            Self::Transition(error) => error.recovery(),
            Self::Passkey(error) => error.recovery(),
            Self::Grant(error) => error.recovery(),
            Self::Owner
            | Self::Denied
            | Self::Operation
            | Self::Retired(_)
            | Self::NotRequired
            | Self::Cost
            | Self::Type
            | Self::Value(_)
            | Self::Lifetime
            | Self::Reason
            | Self::Wider
            | Self::Form
            | Self::Record
            | Self::Time(_) => Recovery::Refuse,
        }
    }

    fn cause(&self) -> Option<Cause> {
        match self {
            Self::Denied | Self::CoolDown(_) => Some(Cause::ApprovalDenied),
            Self::Transition(error) => error.cause(),
            Self::Passkey(error) => error.cause(),
            Self::Grant(error) => error.cause(),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRequired => f.write_str("the operation needs no approval"),
            Self::Cost => f.write_str("the cost does not fit the budget of the permission"),
            Self::Type => f.write_str("no declared type of operation has the identifier and the version"),
            Self::Value(at) => write!(f, "the value at index {at} is missing or outside the kind of its field"),
            Self::Lifetime => f.write_str("the lifetime is zero or too long"),
            Self::Reason => f.write_str("the reason is empty, too long, or fails the text check"),
            Self::Wider => f.write_str("the grant names more than its request"),
            Self::Form => f.write_str("the bytes are not the form of an approval request, or a form is too long"),
            Self::Instance => f.write_str("no pending approval instance has the identity"),
            Self::Expired => f.write_str("the approval instance or the scope ended"),
            Self::Pending => f.write_str("the agent holds the most pending approval instances"),
            Self::OwnerPending => f.write_str("the owner holds the most pending approval instances"),
            Self::Denied => f.write_str("the owner denied the approval instance"),
            Self::CoolDown(until) => write!(
                f,
                "the owner denied a request of the agent: ask again at {}",
                until.as_secs()
            ),
            Self::Approval => f.write_str("the store holds no approval of the instance"),
            Self::Passkey(error) => write!(f, "the passkey assertion refused: {error}"),
            Self::Owner => f.write_str("the passkey or the session is of another account than the owner"),
            Self::Operation => f.write_str("the operation is not the operation of the approval"),
            Self::Grant(error) => write!(f, "the grant refused: {error}"),
            Self::Retired(primitive) => write!(f, "the authority retired {primitive:?}"),
            Self::Record => f.write_str("an approval record has no valid form"),
            Self::Time(error) => write!(f, "the time refused: {error}"),
            Self::Transition(error) => write!(f, "the proposal refused: {error}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<authz::Undecided> for Error {
    fn from(cause: authz::Undecided) -> Self {
        Self::Grant(cause.into())
    }
}

/// The failure of an operation of approval that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;

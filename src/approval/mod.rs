//! Operation approval: the human owner of an agent approves one exact operation of the agent with a passkey, once.
//!
//! A permission of a grant can require approval of each operation ([`grant::Approval::Required`]), or of each operation
//! whose cost is over the threshold of its budget ([`grant::Approval::Above`]). The policy of the application can
//! require it too ([`Requirements::approval`](crate::authz::Requirements::approval)). The check of the request of the
//! agent gives its scope ([`Granted`]), whose [`Granted::needs_approval`] says whether the operation needs an approval.
//! Then the agent asks for an approval of the operation:
//!
//! 1. The agent gives a typed [`Operation`]: a [`Type`] that the application declares, and one value of each of its
//!    fields, which [`Operation::new`] checks against its kind. It also gives a lifetime of at most [`LIFETIME_MAX`]
//!    ([`Approvals::request`]). For a permission with a budget, the cost of the operation is the value of the cost field
//!    of its type, in the unit of the budget. The request names the grant (its owner, its agent, and its revision), the
//!    audience of the credential of the agent, each permission that the operation uses, and the canonical form of the
//!    operation.
//! 2. One commit writes a pending instance: its identity, a nonce of [`NONCE_BYTES`] random bytes, its end, and the
//!    complete request. The identity is a digest of the request ([`Request::instance`]). So an agent has at most one
//!    instance of one operation, a second request for it gives the instance that waits, and the operation finds its
//!    approval with no name from the agent. The commit reads the identity of the agent, its grant, and the policy version
//!    of the scope, so a revocation or a change before it refuses. The instance takes one of the [`PENDING_MAX`] slots of
//!    its agent until its consumption or its end, so the next request refuses with [`Error::Pending`] when the agent
//!    holds each slot.
//! 3. The digest of an instance is the SHA-256 digest of the instance identity, the nonce, the end, and the complete
//!    request, under the domain `rsauthnz.approval.instance.2` ([`digest`]). An approval serves one time: the next
//!    request for an identical operation gets another nonce, so another digest. Give the type a field that tells two
//!    such operations apart, such as the number of an invoice, so that the owner sees the difference.
//! 4. The owner reads a set of at most [`PENDING_MAX`] pending instances of one agent on the approval page of the
//!    application ([`Approvals::review`]): the card shows each operation, with the title of its type, and each field
//!    with its label and its value. The challenge of the WebAuthn assertion of the owner is the SHA-256 digest of the
//!    digests of the instances of the set, in ascending byte order, under the domain `rsauthnz.approval.challenge.2`
//!    ([`challenge`], [`Set`]). The approval of one instance is a set of one. So an assertion for one set cannot
//!    approve another, also a set of identical operations. The owner approves with a passkey assertion with user
//!    verification over the challenge ([`Approvals::approve`]). The check takes the assertion, the current grant, and
//!    the current authority of the owner. One commit consumes each instance of the set that is still pending and
//!    records the one-use approval of its digest, with the algorithm of the passkey, the time of the approval, and the
//!    possible-clone signal of the passkey. An instance that ended or changed before the approval gets none, and the
//!    others still do. The receipt ([`Approved`]) binds the instance identity, the nonce, the digest, and the digests
//!    of the set, and it names the type, its version, and the digest of its descriptor. An auditor who has the
//!    operation, the descriptor of its type, and the receipt calculates again what the assertion signed.
//! 5. Each later check of the approval ([`Approvals::approved`]) reads the retired set of the authority: an approval
//!    whose passkey has a retired algorithm refuses, unless it is from before the time of compromise of the
//!    retirement.
//! 6. The operation consumes the approval in its own commit ([`Approvals::consume`]). The route builds the typed
//!    operation that executes from its own inputs, and for a permission with a budget it charges the cost of that
//!    operation ([`Granted::charge`]). The request of that operation gives the identity of its approval, and the check
//!    compares its digest with the approved digest. So a changed value, type, version, or label finds no approval. The
//!    scope then proposes the operation with the end of the approval ([`Granted::propose`]). So the approval and the
//!    operation commit together or not at all, a scope that needs an approval proposes nothing without one, and an
//!    approval of one cost never approves another. [`Auth::execute`](crate::auth::Auth::execute) does this step in one
//!    call.
//!
//! WebAuthn does not show the operation to the human: the card of the approval page does, from the type and the values.
//! The guarantee is that the card shows each field of the operation that executes with the labels of its type, and no
//! text of the agent outside a text field, not that the human read it.
//!
//! The owner can deny the set instead ([`Approvals::deny`]). One commit ends each instance of the set that is still
//! pending, frees its slots, and starts the cool-down of its agent: each new request of that agent refuses with
//! [`Error::CoolDown`] for [`COOL_DOWN`]. The next read of the instance by the agent gives [`Error::Denied`]. An approval
//! and a denial of one instance read it at one version, so one of them commits. The pending instances of one owner,
//! across each of its agents, have the limit [`OWNER_PENDING_MAX`] too. Thus a flood of requests stops at two limits, and
//! a denied agent cannot ask again at once.
//!
//! An instance and its approval serve only under the grant revision that they bind, and a grant request only while its
//! agent does. After the end of an agent, and after a change or the end of a grant, one more commit ends each request
//! that serves nothing now, also of a child agent, and frees its slots ([`Approvals::prune`]). The first commit does not
//! read the requests, so an agent that asks without a pause cannot delay its own end.
//! [`Slot::commit`](crate::auth::Slot::commit) does both.
//!
//! A pending instance and an approval are not authority anchors: their consumption writes no journal entry, and a
//! restore ends each pending instance and each approval. A restore ends each cool-down too: a cool-down is flood
//! control, not authority.

use alloc::boxed::Box;
use alloc::string::String;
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
use crate::event;
use crate::grant::{self, Grant, Grants, budget};
use crate::id::{
    Action, Agent, Audience, Authority, AuthorityVersion, Human, Id, Principal, Resource, permissions_from_cbor,
    permissions_to_cbor,
};
use crate::limits::Limits;
use crate::passkey::{self, Assertion, RelyingParty};
use crate::retire;
use crate::store::driver::{Driver, Plan, Stamp};
use crate::store::{self, Kind, READ_KEYS_MAX, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Cause, Dependency, Key, OperationId, Proposal, Recover, Recovery};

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
const REQUEST_FORM: &str = "rsauthnz.approval.request.4";

/// The domain of the digest of an instance.
const DIGEST_FORM: &str = "rsauthnz.approval.instance.2";

/// The domain of a challenge: the digests of the instances of a set.
const CHALLENGE_FORM: &str = "rsauthnz.approval.challenge.2";

/// The bytes of one item of the text of a set: the identity of an instance, then its digest.
const SET_ITEM_BYTES: usize = INSTANCE_BYTES + 32;

/// The most characters of the text of a set: the base64url text of [`PENDING_MAX`] items, with no padding.
const SET_TEXT_MAX: usize = PENDING_MAX * SET_ITEM_BYTES / 3 * 4;

// An item has a whole number of base64url characters, so each item of a text starts at a character.
const _: () = assert!(SET_ITEM_BYTES.is_multiple_of(3));

/// The name of the form of a pending instance record, and the domain of its key.
const PENDING_FORM: &str = "rsauthnz.approval.pending.5";

/// The name of the form of an approval record.
const APPROVED_FORM: &str = "rsauthnz.approval.approved.6";

/// The name of the form of a slot record, and the domain of its key.
const SLOT_FORM: &str = "rsauthnz.approval.slot.1";

/// The first item of the record `[form, id]` of a denied instance, of the key of a slot of an owner, and of the
/// cool-down record of an agent.
const DENIED_FORM: &str = "rsauthnz.approval.denied.2";
const OWNER_SLOT_FORM: &str = "rsauthnz.approval.owner-slot.1";
const COOL_DOWN_FORM: &str = "rsauthnz.approval.cool-down.1";

/// The domain of the operation identity of an approval.
const OPERATION_FORM: &str = "rsauthnz.approval.operation.2";

/// The actions of the audit records of a request, of an approval, of an approval with the possible-clone signal, of a
/// denial, and of the end of the requests that serve nothing.
const REQUEST_ACTION: &str = "approval.request";
const APPROVE_ACTION: &str = "approval.approve";
const APPROVE_CLONE_ACTION: &str = "approval.approve.possible-clone";
const DENY_ACTION: &str = "approval.deny";
const END_ACTION: &str = "approval.end";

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
    pub fn text(&self) -> String {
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

/// The complete request of an approval: the grant, the audience, the permissions, and the typed operation. Its canonical
/// CBOR form ([`Self::form`]) is the request that the challenge binds.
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
    /// Each action on a resource that the operation uses.
    pub permissions: Vec<(Id<Action>, Id<Resource>)>,
    /// The typed operation.
    pub operation: Operation,
}

impl Request {
    /// The canonical CBOR form `["rsauthnz.approval.request.4", authority, agent, owner, revision, audience,
    /// [[resource, action], …], operation]`, with the canonical form of the operation ([`Operation::form`]) as a byte
    /// string.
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
            permissions_to_cbor(&self.permissions),
            Value::Bytes(self.operation.form()),
        ]);
        cbor::encode(&form, Limits::default()).map_err(|_| Error::Form)
    }

    /// The identity of the instance of this request: the first [`INSTANCE_BYTES`] bytes of the SHA-256 digest of its
    /// form.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of the request.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::form`].
    pub fn instance(&self) -> Result<InstanceId, Error> {
        let digest = crypto::sha256(&self.form()?);
        Ok(InstanceId(
            *digest.first_chunk().expect("a SHA-256 digest has 32 bytes"),
        ))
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
            permissions,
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
            permissions: permissions_from_cbor(permissions).ok_or(Error::Form)?,
            operation: Operation::parse(operation, |id, version| Type::parse(id, version, descriptor))
                .ok_or(Error::Form)?,
        })
    }
}

/// A pending approval instance: its identity, its nonce, its end, and its complete request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    /// The identity of the instance ([`Request::instance`]).
    pub id: InstanceId,
    /// The nonce of the instance.
    pub nonce: [u8; NONCE_BYTES],
    /// The end of the instance, as the time since the Unix epoch in whole seconds.
    pub expires: Duration,
    /// The complete request.
    pub request: Request,
    /// The slot of its agent that the instance holds, below [`PENDING_MAX`].
    slot: u8,
    /// The slot of its owner that the instance holds, below [`OWNER_PENDING_MAX`].
    owner_slot: u8,
}

impl Instance {
    /// The digest of the instance ([`digest`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of the request.
    ///
    /// # Errors
    ///
    /// The errors of [`Request::form`] and [`digest`].
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        digest(&self.id, &self.nonce, self.expires, &self.request.form()?)
    }

    /// What the instance holds.
    const fn holder(&self) -> Holder<'_> {
        let request = &self.request;
        (&request.agent, &request.owner, self.slot, self.owner_slot, self.expires)
    }

    /// The record form ([`Self::to_cbor`]), or [`Error::Form`] if it is not within [`Limits::default`], which each read of
    /// it takes.
    fn record(&self) -> Result<Box<[u8]>, Error> {
        encoded(&self.to_cbor(&self.request.form()?))
    }

    /// The form `[form, id, nonce, slot, owner_slot, expires, request, descriptor]`, with the form `request` of the
    /// request. The descriptor of the type makes the record whole, so the review shows the card that the request bound,
    /// also after a change of the declared types.
    fn to_cbor<'a>(&'a self, request: &'a [u8]) -> Value<'a> {
        Value::Array(vec![
            Value::Text(PENDING_FORM),
            Value::Bytes(self.id.as_bytes()),
            Value::Bytes(&self.nonce),
            Value::Unsigned(self.slot.into()),
            Value::Unsigned(self.owner_slot.into()),
            Value::Unsigned(self.expires.as_secs()),
            Value::Bytes(request),
            Value::Bytes(self.request.operation.operation_type().descriptor()),
        ])
    }

    /// The instance of the record form `data`, or `None` for another form.
    fn parse(data: &[u8]) -> Option<Self> {
        Self::from_cbor(&cbor::decode(data, Limits::default()).ok()?)
    }

    /// The instance of the form `value` ([`Self::to_cbor`]), or `None` for another form.
    fn from_cbor(value: &Value<'_>) -> Option<Self> {
        let Value::Array(items) = value else {
            return None;
        };
        let [
            Value::Text(PENDING_FORM),
            Value::Bytes(id),
            Value::Bytes(nonce),
            Value::Unsigned(slot),
            Value::Unsigned(owner_slot),
            Value::Unsigned(expires),
            Value::Bytes(form),
            Value::Bytes(descriptor),
        ] = items.as_slice()
        else {
            return None;
        };
        Some(Self {
            id: InstanceId((*id).try_into().ok()?),
            nonce: (*nonce).try_into().ok()?,
            expires: Duration::from_secs(*expires),
            request: Request::parse(form, descriptor).ok()?,
            slot: slot_of(*slot)?,
            owner_slot: owner_slot_of(*owner_slot)?,
        })
    }
}

/// A one-use approval of an instance by its owner, as its commit records it: the receipt that binds the instance
/// identity, the nonce, the end, the digest of the instance, and the digests of its set, with the algorithm of the passkey, the
/// time of the approval, and the possible-clone signal. Its operation names the type, the version, and the descriptor
/// digest ([`Operation::operation_type`]). An auditor with the operation and the descriptor calculates the digest again
/// ([`digest`]), then the challenge that the assertion signed ([`challenge`] of `set`), and renders the same card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    /// The approved instance: its identity, its nonce, its end, and its complete request.
    pub instance: Instance,
    /// The digest of the instance ([`digest`]). The consumption compares the digest of the operation with it.
    pub digest: [u8; 32],
    /// The digests of the instances of the set of the assertion, in ascending byte order: their challenge
    /// ([`challenge`]) is the challenge that the assertion signed. The set holds `digest`.
    pub set: Box<[[u8; 32]]>,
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
    /// The record form `[form, instance, digest, set, algorithm, approved, possible_clone]`, with the form of the
    /// instance ([`Instance::to_cbor`]), or [`Error::Form`] if it is not within [`Limits::default`].
    fn record(&self) -> Result<Box<[u8]>, Error> {
        let form = self.instance.request.form()?;
        let set = self.set.iter().map(|digest| Value::Bytes(digest)).collect();
        encoded(&Value::Array(vec![
            Value::Text(APPROVED_FORM),
            self.instance.to_cbor(&form),
            Value::Bytes(&self.digest),
            Value::Array(set),
            Value::Unsigned(self.algorithm.number()),
            Value::Unsigned(self.approved.as_secs()),
            Value::Bool(self.possible_clone),
        ]))
    }

    /// The approval of the record form `data`, or `None` for another form.
    fn parse(data: &[u8]) -> Option<Self> {
        let value = cbor::decode(data, Limits::default()).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(APPROVED_FORM),
            instance,
            Value::Bytes(digest),
            Value::Array(set),
            Value::Unsigned(algorithm),
            Value::Unsigned(approved),
            Value::Bool(possible_clone),
        ] = items.as_slice()
        else {
            return None;
        };
        let set = set.iter().map(|digest| match digest {
            Value::Bytes(digest) => (*digest).try_into().ok(),
            _ => None,
        });
        let set: Box<[[u8; 32]]> = set.collect::<Option<_>>()?;
        let digest = (*digest).try_into().ok()?;
        ((1..=PENDING_MAX).contains(&set.len()) && set.contains(&digest)).then_some(())?;
        Some(Self {
            instance: Instance::from_cbor(instance)?,
            digest,
            set,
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

/// The approval that an operation of an agent waits for ([`auth::Error::Waiting`](crate::auth::Error::Waiting)). Send the
/// owner to `page`. After the approval, the agent sends the same request again before `expires`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// The identity of the pending instance, for its status ([`Approvals::status`]).
    pub instance: InstanceId,
    /// The end of the instance, as the time since the Unix epoch in whole seconds.
    pub expires: Duration,
    /// The address of the approval page of the instance.
    pub page: String,
}

/// The consumption of an approval by the operation that it approved ([`Approvals::consume`]): the scope holds it, and
/// its proposal reads the approval and its slots at their versions and ends each one ([`Granted::propose`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consumption {
    /// The approval and its slots.
    ends: Vec<(Key, AuthorityVersion)>,
    retired: Dependency,
    expires: Duration,
}

impl Consumption {
    /// Adds to `proposal` the read of the approval and of its slots at their versions and of the retired set, the end of
    /// the approval and of its slots, and the end of the proposal at the end of the approval.
    pub(crate) fn apply(&self, proposal: &mut Proposal) -> Result<(), transition::Error> {
        proposal.read(self.retired.clone())?;
        for (key, version) in &self.ends {
            proposal.end(key.clone(), version.clone())?;
        }
        proposal.until(self.expires);
        Ok(())
    }
}

/// What a pending instance or grant request holds: its agent, its owner, its slot of each one, and its end.
type Holder<'a> = (&'a Id<Agent>, &'a Id<Human>, u8, u8, Duration);

/// A new record: its key, its version, and its data.
type New = (Key, AuthorityVersion, Box<[u8]>);

/// A request that holds a slot of its agent and a slot of its owner.
enum Placed {
    Asked(Asked),
    Pending(Instance),
    /// An approved instance keeps its slots until its consumption.
    Approved(Instance),
}

impl Placed {
    /// The request of `record`. [`Error::Denied`] after its denial, and [`Error::Instance`] after the approval of a grant
    /// request: neither holds a slot.
    fn parse(record: &Record, limits: Limits) -> Result<Self, Error> {
        if let Some(asked) = Asked::parse(&record.data, limits) {
            return Ok(Self::Asked(asked));
        }
        match Approved::parse(&record.data) {
            Some(approved) => Ok(Self::Approved(approved.instance)),
            None => pending(record).map(Self::Pending),
        }
    }

    const fn id(&self) -> &InstanceId {
        match self {
            Self::Asked(asked) => &asked.id,
            Self::Pending(instance) | Self::Approved(instance) => &instance.id,
        }
    }

    const fn holder(&self) -> Holder<'_> {
        match self {
            Self::Asked(asked) => asked.holder(),
            Self::Pending(instance) | Self::Approved(instance) => instance.holder(),
        }
    }

    /// The request of an instance, or `None` for a grant request.
    const fn request(&self) -> Option<&Request> {
        match self {
            Self::Asked(_) => None,
            Self::Pending(instance) | Self::Approved(instance) => Some(&instance.request),
        }
    }
}

/// The digest of the instance `id` with the nonce `nonce` and the end `expires` for the canonical request `request`
/// ([`Request::form`]): the SHA-256 digest of the canonical CBOR form `["rsauthnz.approval.instance.2", id, nonce,
/// expires, request]`, with `expires` in seconds since the Unix epoch. An auditor with the operation and the fields of the
/// instance calculates it again.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of the request.
///
/// # Errors
///
/// [`Error::Form`] if the digest form is not within [`Limits::default`]: the request is longer than any request form.
pub fn digest(
    id: &InstanceId,
    nonce: &[u8; NONCE_BYTES],
    expires: Duration,
    request: &[u8],
) -> Result<[u8; 32], Error> {
    let form = encoded(&Value::Array(vec![
        Value::Text(DIGEST_FORM),
        Value::Bytes(id.as_bytes()),
        Value::Bytes(nonce),
        Value::Unsigned(expires.as_secs()),
        Value::Bytes(request),
    ]))?;
    Ok(crypto::sha256(&form))
}

/// The bytes of the form `value`, or [`Error::Form`] if it is not within [`Limits::default`].
fn encoded(value: &Value<'_>) -> Result<Box<[u8]>, Error> {
    let form = cbor::encode(value, Limits::default()).map_err(|_| Error::Form)?;
    Ok(form.into_boxed_slice())
}

/// The WebAuthn challenge of a set of instances with the digests `digests` ([`digest`]): the SHA-256 digest of the
/// canonical CBOR form `["rsauthnz.approval.challenge.2", [digest, …]]`, with the digests in ascending byte order. So
/// the order of the card does not change the challenge, and two different sets never get the same challenge.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of at most [`PENDING_MAX`] digests.
///
/// # Errors
///
/// [`Error::Set`] for no digest or more than [`PENDING_MAX`].
pub fn challenge(digests: &[[u8; 32]]) -> Result<[u8; 32], Error> {
    (1..=PENDING_MAX).contains(&digests.len()).ok_or(Error::Set)?;
    let mut sorted = digests.to_vec();
    sorted.sort_unstable();
    let sorted = sorted.iter().map(|digest| Value::Bytes(digest)).collect();
    let form = cbor::form([Value::Text(CHALLENGE_FORM), Value::Array(sorted)]);
    Ok(crypto::sha256(&form))
}

/// A set of pending instances of one agent that one passkey assertion approves: the identity and the digest of each
/// instance ([`digest`]), at most [`PENDING_MAX`], each identity once, in the order of the card. The review gives the
/// set to the page as text ([`Self::text`]), and the page gives it back with the assertion ([`Self::parse`]). The
/// approval needs the digest of each instance from the page: an instance that ended has no record from which to
/// calculate it again, and the challenge covers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Set {
    ids: Vec<InstanceId>,
    digests: Vec<[u8; 32]>,
}

impl Set {
    /// The set of the pending instances `instances` of one agent, in their order.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of each request.
    ///
    /// # Errors
    ///
    /// [`Error::Set`] for no instance, more than [`PENDING_MAX`], an identity twice, or instances of more than one
    /// agent. The errors of [`Instance::digest`].
    pub fn new(instances: &[Instance]) -> Result<Self, Error> {
        let ids: Vec<InstanceId> = instances.iter().map(|instance| instance.id).collect();
        listed(&ids).ok_or(Error::Set)?;
        let agent = instances.first().map(|first| &first.request.agent);
        let one = instances.iter().all(|instance| Some(&instance.request.agent) == agent);
        one.ok_or(Error::Set)?;
        let digests = instances.iter().map(Instance::digest).collect::<Result<_, _>>()?;
        Ok(Self { ids, digests })
    }

    /// The set of the text `text` ([`Self::text`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Set`] for a text that is not the base64url text of one to [`PENDING_MAX`] items, or that names an
    /// identity twice.
    pub fn parse(text: &str) -> Result<Self, Error> {
        (text.len() <= SET_TEXT_MAX).ok_or(Error::Set)?;
        let mut bytes = [0; PENDING_MAX * SET_ITEM_BYTES];
        let bytes = Url.decode(text.as_bytes(), &mut bytes).map_err(|_| Error::Set)?;
        let (items, rest) = bytes.as_chunks::<SET_ITEM_BYTES>();
        rest.is_empty().ok_or(Error::Set)?;
        let split = items.iter().map(|item| {
            let (id, digest) = item
                .split_first_chunk::<INSTANCE_BYTES>()
                .expect("an item holds an identity");
            (
                InstanceId(*id),
                <[u8; 32]>::try_from(digest).expect("an item holds a digest"),
            )
        });
        let (ids, digests): (Vec<_>, Vec<_>) = split.unzip();
        listed(&ids).ok_or(Error::Set)?;
        Ok(Self { ids, digests })
    }

    /// The base64url text of the set, with no padding: the identity and then the digest of each instance, in order.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn text(&self) -> String {
        let bytes: Vec<u8> = self
            .ids
            .iter()
            .zip(&self.digests)
            .flat_map(|(id, digest)| id.as_bytes().iter().chain(digest))
            .copied()
            .collect();
        let mut text = [0; SET_TEXT_MAX];
        let text = Url
            .encode(&bytes, &mut text)
            .expect("a set has at most SET_TEXT_MAX characters");
        core::str::from_utf8(text).expect("base64url is ASCII").into()
    }

    /// The identities of the instances, in order.
    #[must_use]
    pub fn ids(&self) -> &[InstanceId] {
        &self.ids
    }

    /// The WebAuthn challenge of the set ([`challenge`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest of at most [`PENDING_MAX`] digests.
    #[must_use]
    pub fn challenge(&self) -> [u8; 32] {
        challenge(&self.digests).expect("a set holds one to PENDING_MAX digests")
    }
}

/// Whether `ids` names one to [`PENDING_MAX`] instances, each once.
fn listed(ids: &[InstanceId]) -> bool {
    let once = ids
        .iter()
        .enumerate()
        .all(|(at, id)| !ids.iter().take(at).any(|earlier| earlier == id));
    (1..=PENDING_MAX).contains(&ids.len()) && once
}

/// Checks that the revision `revision` of a request is the current one of `grant`, and that `decisions` permit each of
/// `asked`, the permissions of the request, to the owner at `latest`. Each change of a grant gives it another revision, so
/// an equal one names the audience and the permissions of the request.
fn held(
    grant: &Grant,
    revision: Stamp,
    asked: &[authz::Request<'_>],
    decisions: &[authz::Decision<'_>],
    latest: Duration,
) -> Result<(), grant::Error> {
    (grant.revision == revision).ok_or(grant::Error::Revision)?;
    (latest < grant.deadline).ok_or(grant::Error::Expired)?;
    asked.iter().zip(decisions).try_for_each(|(asked, decision)| {
        (*decision.version == grant.policy).ok_or(grant::Error::Policy)?;
        decision.valid(asked, latest).map(|_| ()).ok_or(grant::Error::Authority)
    })
}

/// Whether `failure` is the end of an instance: no record, its approval or its denial, or its end. An operation on a
/// set skips such an instance, and refuses with the first such failure when it skips each one.
fn ended<E>(failure: &Failure<E>) -> bool {
    matches!(
        failure,
        Failure::Refused(Error::Instance | Error::Expired | Error::Denied)
    )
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

    /// Proposes a pending instance of the approval of the typed operation `operation` of `scope`, which ends
    /// `lifetime` after `now`, or at the end of the scope when that is earlier. [`Operation::new`] checked each value
    /// against its kind. For a permission with a budget, charge the cost of the operation first ([`Operation::cost`],
    /// [`Granted::charge`]): the owner approves no operation that is over the rest of the budget. The checks of the bounds
    /// come first, before any read. When an instance of the same request waits for the owner, or has its approval, the
    /// call gives that instance and no proposal. So a repeated request asks the owner once.
    ///
    /// The request reads the cool-down record of the agent, and it refuses before the end of a cool-down. It reads the
    /// [`PENDING_MAX`] slots of the agent and the [`OWNER_PENDING_MAX`] slots of its owner, and the instance takes a
    /// free one of each at random, so two concurrent requests seldom take the same slot. The instance has a new nonce
    /// from `random`. The proposal reads the identity of the agent, its grant, and the policy version of the scope
    /// ([`Granted::propose`]), so a revocation or a change of the grant before the commit refuses it. It reads the absence
    /// of both slots and writes them, so a concurrent request that took a slot makes the commit conflict: the agent never
    /// holds more than [`PENDING_MAX`] instances, and the owner never more than [`OWNER_PENDING_MAX`]. It reads the
    /// cool-down record at its version, or its absence, so a denial that commits first makes it conflict. Its audit names
    /// the agent as the actor, its owner, and the action `rsauthnz:approval.request`. Commit the proposal with the plan.
    /// The instance serves only after the accepted commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The checks of the bounds, one SHA-256 digest of the request,
    /// and one read of two keys. A new instance adds one read of the [`PENDING_MAX`] slots of the agent, one read of the
    /// [`OWNER_PENDING_MAX`] slots of the owner, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Cost`] and [`Error::NotRequired`] as for [`Self::consume`]. [`Error::Lifetime`] for a lifetime that is zero
    /// or longer than [`LIFETIME_MAX`]. [`Error::Expired`] if the scope ends at or before `now`. [`Error::Denied`] if the
    /// owner denied the same request before its end, and [`Error::CoolDown`] before the end of the cool-down after a
    /// denial of an instance of the agent. [`Error::Pending`] if the agent holds [`PENDING_MAX`] instances, and
    /// [`Error::OwnerPending`] if its owner holds [`OWNER_PENDING_MAX`]. [`Error::Form`] for a request with no record
    /// within [`Limits::default`], such as one with identifiers that are too long. [`Error::Time`] for a reading with no
    /// bound, [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    pub async fn request<S: Store>(
        &self,
        store: &mut S,
        scope: &Granted,
        operation: &Operation,
        lifetime: Duration,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Option<(Proposal, Plan)>, Instance), Failure<S::Error>> {
        let request = self.asks(scope, operation)?;
        (!lifetime.is_zero() && lifetime <= LIFETIME_MAX).ok_or(Error::Lifetime)?;
        let latest = now.latest()?;
        (latest < scope.deadline()).ok_or(Error::Expired)?;
        let (id, cool_key) = (request.instance()?, self.cool_down_key(scope.agent()));
        let [earlier, cooling] = store
            .read_keys([&self.key(&id), &cool_key])
            .await
            .map_err(Failure::Store)?;
        // An ended record stays until the expiry pass, and the new instance replaces it.
        if let Some(record) = earlier.as_ref().filter(|record| live(record, latest)) {
            return match Placed::parse(record, self.grants.limits)? {
                Placed::Pending(instance) | Placed::Approved(instance) => Ok((None, instance)),
                Placed::Asked(_) => Err(Error::Record.into()),
            };
        }
        let cooling = cooled(cool_key, cooling.as_ref(), latest)?;
        let (slot, owner_slot) = self.free(store, scope.agent(), scope.owner(), random).await?;
        let expires = now.estimate().saturating_add(lifetime).min(scope.deadline());
        let instance = Instance {
            id,
            nonce: draw(random),
            expires: Duration::from_secs(expires.as_secs()),
            request,
            slot,
            owner_slot,
        };
        let request = Value::Bytes(id.as_bytes());
        let mut proposal = scope.proposal(OperationId::random(random), Some(REQUEST_ACTION), request, now)?;
        proposal.read(cooling)?;
        let event = (event::Type::ApprovalRequested, "instance", &id);
        let previous = earlier.as_ref().map(|record| &record.version);
        self.place(&mut proposal, event, instance.holder(), previous, instance.record()?)?;
        Ok((Some((proposal, Plan::default())), instance))
    }

    /// The request of the approval of `operation` of `scope`.
    fn asks(&self, scope: &Granted, operation: &Operation) -> Result<Request, Error> {
        scope.charges(operation).ok_or(Error::Cost)?;
        scope.needs_approval().ok_or(Error::NotRequired)?;
        Ok(Request {
            authority: self.grants.authority.clone(),
            agent: scope.agent().clone(),
            owner: scope.owner().clone(),
            revision: scope.revision(),
            audience: scope.audience().clone(),
            permissions: scope.pairs(),
            operation: operation.clone(),
        })
    }

    /// The pending instance `id` at `now`, for its status.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Instance`] if the store holds no pending instance `id`: no commit wrote it, its approval consumed it,
    /// or a restore ended it. [`Error::Denied`] after its denial, [`Error::Expired`] at or after its end,
    /// [`Error::Time`] for a reading with no bound, [`Error::Record`] for a record with no valid form, and
    /// [`Failure::Store`] if the read fails.
    pub async fn instance<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        now: Reading,
    ) -> Result<Instance, Failure<S::Error>> {
        let latest = now.latest()?;
        Ok(self.open(store, id, latest).await?.0)
    }

    /// The pending instance `id` at `latest`, with its record.
    async fn open<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        latest: Duration,
    ) -> Result<(Instance, Record), Failure<S::Error>> {
        let record = store.read(&self.key(id)).await.map_err(Failure::Store)?;
        let record = record.ok_or(Error::Instance)?;
        let instance = pending(&record)?;
        (instance.id == *id && instance.request.authority == self.grants.authority).ok_or(Error::Record)?;
        (latest < instance.expires).ok_or(Error::Expired)?;
        Ok((instance, record))
    }

    /// The pending instances `ids` of one agent at `now`, for the approval page of their owner, and their set: the card
    /// shows the operation of each instance of the set, and the page takes the challenge of the set
    /// ([`Set::challenge`]) for the assertion and its text ([`Set::text`]) for the approval. The set holds each instance
    /// of `ids` that is still pending, in the order of `ids`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read of each instance, at most [`PENDING_MAX`].
    ///
    /// # Errors
    ///
    /// [`Error::Set`] before any read for no identity, more than [`PENDING_MAX`], or an identity twice, and after the
    /// reads for instances of more than one agent. If no instance of `ids` is pending, the error of [`Self::instance`]
    /// for the first one. [`Error::Record`] for a record with no valid form, [`Error::Time`] for a reading with no bound,
    /// and [`Failure::Store`] if a read fails.
    pub async fn review<S: Store>(
        &self,
        store: &mut S,
        ids: &[InstanceId],
        now: Reading,
    ) -> Result<(Vec<Instance>, Set), Failure<S::Error>> {
        listed(ids).ok_or(Error::Set)?;
        let latest = now.latest()?;
        let (mut instances, mut first) = (Vec::with_capacity(ids.len()), None);
        for id in ids {
            match self.open(store, id, latest).await {
                Ok((instance, _)) => instances.push(instance),
                Err(failure) if ended(&failure) => _ = first.get_or_insert(failure),
                Err(failure) => return Err(failure),
            }
        }
        if instances.is_empty() {
            return Err(first.unwrap_or(Failure::Refused(Error::Instance)));
        }
        let set = Set::new(&instances)?;
        Ok((instances, set))
    }

    /// The pending instances and the pending grant requests of `owner` at `now`, each in the order of its end: what waits
    /// for the decision of the owner, across its agents. Show the card of each operation. For the challenge of an
    /// approval, use [`Self::review`].
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of the [`OWNER_PENDING_MAX`] slots of the owner, and
    /// one read of the records that they name.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for a record with no valid form, [`Error::Time`] for a reading with no bound, and
    /// [`Failure::Store`] if a read fails.
    pub async fn list<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        now: Reading,
    ) -> Result<(Vec<Instance>, Vec<Asked>), Failure<S::Error>> {
        let latest = now.latest()?;
        let (mut instances, mut requests) = (Vec::new(), Vec::new());
        for (placed, _) in self.placed(store, owner).await? {
            match placed {
                Placed::Asked(asked) if latest < asked.expires => requests.push(asked),
                Placed::Pending(instance) if latest < instance.expires => instances.push(instance),
                _ => {}
            }
        }
        instances.sort_by_key(|instance| instance.expires);
        requests.sort_by_key(|asked| asked.expires);
        Ok((instances, requests))
    }

    /// Each request that holds a slot of `owner`, with the version of its record.
    async fn placed<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
    ) -> Result<Vec<(Placed, AuthorityVersion)>, Failure<S::Error>> {
        let slots = store.read_keys(self.owner_slots(owner).each_ref()).await;
        let slots = slots.map_err(Failure::Store)?;
        let (mut taken, mut keys) = (Vec::new(), Vec::new());
        for (at, slot) in (0..).zip(&slots) {
            if let Some(slot) = slot {
                taken.push(at);
                keys.push(self.key(&slotted(&slot.data).ok_or(Error::Record)?));
            }
        }
        let records = store::read_many(store, &keys.iter().collect::<Vec<_>>()).await;
        let mut placed = Vec::new();
        for (at, record) in taken.into_iter().zip(records.map_err(Failure::Store)?) {
            let Some(record) = record else { continue };
            match Placed::parse(&record, self.grants.limits) {
                Ok(request) if request.holder().3 == at => placed.push((request, record.version)),
                // Another commit ended the slot after its read, or an ended instance of the same request left it.
                Ok(_) | Err(Error::Instance | Error::Denied) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(placed)
    }

    /// Proposes the end of the requests of `owner` that serve nothing now, or gives `None` when there is none: each
    /// request of an agent that ended, and each instance and each approval of a grant that changed or ended, also of a
    /// grant above a child. The commit ends the record and the slots of each one. It ends at most a third of
    /// [`Limits::dependencies`] requests, so repeat the call until it gives `None`, also after a conflict. Its audit names
    /// the owner and the action `rsauthnz:approval.end`.
    ///
    /// Call it after the commit of a revocation, a stop, or a change of a grant, never in that commit: a request that
    /// takes a slot at the same time would make the revocation conflict. [`Slot::commit`](crate::auth::Slot::commit) does
    /// this. Until the call, each such request refuses its approval and its consumption, and it holds its slots.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of the [`OWNER_PENDING_MAX`] slots of the owner. When
    /// a request holds one: one read of the requests, one or two reads of the identities and the grants of their agents,
    /// one read for each instance of a child, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for a record with no valid form, [`Error::Transition`] for the proposal, and [`Failure::Store`]
    /// if a read fails.
    pub async fn prune<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Option<(Proposal, Plan)>, Failure<S::Error>> {
        let Grants {
            agents,
            authority,
            limits,
            ..
        } = &self.grants;
        // A request names a grant that was current at its commit. So the reads of the grants come after the read of the
        // requests: an earlier read would end a request of a later grant.
        let placed = self.placed(store, owner).await?;
        if placed.is_empty() {
            return Ok(None);
        }
        let mut keys = vec![agents.anchor_key(owner)];
        for (placed, _) in &placed {
            let (agent, ..) = placed.holder();
            keys.extend([agents.agent_key(agent), grant::key(authority, owner, agent)]);
        }
        let mut records = budget::records(store, &keys).await?.into_iter();
        let anchor = records.next().flatten();
        let mut ended = Vec::new();
        for (placed, version) in placed {
            let (identity, grant) = (records.next().flatten(), records.next().flatten());
            let serves = self.serves(store, &placed, anchor.as_ref(), identity.as_ref(), grant.as_ref());
            if !serves.await? {
                ended.push((placed, version));
            }
        }
        // The commit reads the record and the two slots of each request.
        ended.truncate(limits.dependencies / 3);
        if ended.is_empty() {
            return Ok(None);
        }
        let audit = Audit::of(Principal::Human(owner.clone()), END_ACTION, now);
        let ids = ended.iter().map(|(placed, _)| Value::Bytes(placed.id().as_bytes()));
        let mut proposal = Proposal::new(
            OperationId::random(random),
            audit,
            &Value::Array(ids.collect()),
            *limits,
        )?;
        for (placed, version) in &ended {
            proposal.end(self.key(placed.id()), version.clone())?;
            for (slot, version, _) in self.slots(placed.id(), placed.holder()) {
                proposal.end(slot, version)?;
            }
        }
        Ok(Some((proposal, Plan::default())))
    }

    /// Whether an approval of `placed` can still take effect: the identity `identity` of its agent is of the anchor
    /// `anchor`, and for an instance, `grant` and the grant of each ancestor have the revision that the instance binds.
    async fn serves<S: Store>(
        &self,
        store: &mut S,
        placed: &Placed,
        anchor: Option<&Record>,
        identity: Option<&Record>,
        grant: Option<&Record>,
    ) -> Result<bool, Failure<S::Error>> {
        let limits = self.grants.limits;
        let Some(identity) = identity else { return Ok(false) };
        let identity = Identity::parse(placed.holder().0, identity, limits).ok_or(Error::Record)?;
        if !identity.anchored(anchor) {
            return Ok(false);
        }
        let Some(request) = placed.request() else {
            return Ok(true);
        };
        let Some(grant) = grant else { return Ok(false) };
        let grant = Grant::parse(grant, limits).ok_or(Error::Record)?;
        if grant.revision != request.revision {
            return Ok(false);
        }
        match authz::ancestors(&self.grants, store, &grant).await {
            Ok(_) => Ok(true),
            Err(grant::Failure::Refused(grant::Error::NoGrant | grant::Error::Revision)) => Ok(false),
            Err(failure) => Err(failure.into()),
        }
    }

    /// Proposes the approval of the set `set` of pending instances of one agent by its owner, with the passkey assertion
    /// `assertion` of the relying party `rp`, at `now`. In order: each instance that is still pending has the digest
    /// that the set names. The assertion is over the challenge of the set, of the origin of `rp`, by a passkey of the
    /// owner with user verification, and its algorithm is not retired. The agent, its grant, and each grant above a child
    /// are current. For each pending instance: the grant has the revision of its request, so it names the audience and the
    /// permissions of the request, its deadline did not pass, and `policy` is at the version of the grant and permits the
    /// owner each permission now.
    ///
    /// One commit consumes each pending instance that passes its checks and records the one-use approval of its digest,
    /// at the key of the instance, until the end of the instance. An instance that ended, or that fails its own checks,
    /// gets no approval, and the others still do. Its proposal reads each approved instance, the identity of the agent,
    /// the grant and each grant above a child, the policy version, the account revision of the owner, the credential
    /// record, and the retired set, so a change of each before the commit refuses it. It writes the credential record when
    /// its counter advances. Its operation identity is a digest of the challenge, so two approvals of one set commit at
    /// most once, and a server looks up a lost reply by it. Two sets that hold one instance read it at one version, so it
    /// gets one approval.
    /// Its audit names the owner and the request `[challenge, [[id, nonce, digest], …]]` of the approved instances, with
    /// the action `rsauthnz:approval.approve`, or `rsauthnz:approval.approve.possible-clone` when the signature counter
    /// of the passkey did not advance. The receipts ([`Approved`]) are valid only after the accepted commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check of the passkey, the read of each
    /// instance, the reads of the account revision, of the credential and the retired set, of the identity and the
    /// grant, and of the grants above a child, one policy decision for each permission of each instance, and the
    /// commit.
    ///
    /// # Errors
    ///
    /// Each error of one instance refuses only that instance. When each instance refuses, the error of the first one:
    ///
    /// - [`Error::Instance`] if no pending instance has the identity: no commit wrote it, an approval consumed it, or a
    ///   restore ended it. [`Error::Denied`] after its denial, and [`Error::Expired`] at or after its end.
    /// - [`Error::Grant`] with [`grant::Error::Revision`] after a change of the grant, [`grant::Error::Expired`] after
    ///   its deadline, [`grant::Error::Policy`] for another policy version, and [`grant::Error::Authority`] if the owner
    ///   does not hold each permission now.
    ///
    /// These errors refuse the whole set:
    ///
    /// - [`Error::Set`] for a pending instance whose digest is not the digest of the set, or instances of more than one
    ///   agent.
    /// - [`Error::Passkey`] for each refusal of the assertion: [`passkey::Error::Challenge`] for an assertion over
    ///   another challenge, also of another set with identical operations, and [`passkey::Error::UserVerification`] with
    ///   no user verification. [`Error::Owner`] for a passkey of another account.
    /// - [`Error::Grant`] with [`grant::Error::NotEnrolled`] or [`grant::Error::NoGrant`] after a revocation. For a child,
    ///   [`grant::Error::NoGrant`] or [`grant::Error::Revision`] after the end or a change of a grant above it.
    /// - [`Error::Record`] for a record with no valid form, [`Error::Time`] for a reading with no bound,
    ///   [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the relying party, the set, the assertion, the policy, the time, and the driver are each one input of one approval"
    )]
    pub async fn approve<S: Store>(
        &self,
        store: &mut S,
        rp: &RelyingParty,
        set: &Set,
        assertion: &Assertion,
        policy: &(impl Policy + ?Sized),
        now: Reading,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Vec<Approved>), Failure<S::Error>> {
        let (authority, limits) = (&self.grants.authority, self.grants.limits);
        let latest = now.latest()?;
        let (mut open, mut first) = (Vec::with_capacity(set.ids.len()), None);
        for (id, digest) in set.ids.iter().zip(&set.digests) {
            match self.open(store, id, latest).await {
                Ok((instance, record)) => {
                    (instance.digest()? == *digest).ok_or(Error::Set)?;
                    open.push((instance, record, *digest));
                }
                Err(failure) if ended(&failure) => _ = first.get_or_insert(failure),
                Err(failure) => return Err(failure),
            }
        }
        let Some((head, _, _)) = open.first() else {
            return Err(first.unwrap_or(Failure::Refused(Error::Instance)));
        };
        let (agent, owner) = (head.request.agent.clone(), head.request.owner.clone());
        let one = open
            .iter()
            .all(|(instance, _, _)| instance.request.agent == agent && instance.request.owner == owner);
        one.ok_or(Error::Set)?;
        let challenge = set.challenge();
        let asserted = rp.assert(store, assertion, &challenge, now).await?;
        let evidence = asserted.evidence();
        let verified = evidence.user_verified();
        verified.ok_or(Error::Passkey(passkey::Error::UserVerification))?;
        let possible_clone = evidence.possible_clone();
        (*asserted.account() == owner).ok_or(Error::Owner)?;
        let identity_key = self.grants.agents.agent_key(&agent);
        let grant_key = grant::key(authority, &owner, &agent);
        let anchor_key = self.grants.agents.anchor_key(&owner);
        let [identity, record, anchor] = store
            .read_keys([&identity_key, &grant_key, &anchor_key])
            .await
            .map_err(Failure::Store)?;
        let identity = identity.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let current = Identity::parse(&agent, &identity, limits).ok_or(Error::Record)?;
        (current.owner == owner).ok_or(Error::Grant(grant::Error::Owner))?;
        // The one stop of the owner ended the anchor record that the identity binds.
        current
            .anchored(anchor.as_ref())
            .ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let anchor = anchor.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let record = record.ok_or(Error::Grant(grant::Error::NoGrant))?;
        let grant = Grant::parse(&record, limits)
            .filter(|grant| grant.agent == agent && grant.owner == owner)
            .ok_or(Error::Record)?;
        let ancestors = authz::ancestors(&self.grants, store, &grant).await?;
        let principal = Principal::Human(owner.clone());
        let (mut approved, mut decided) = (Vec::with_capacity(open.len()), authz::Reads::new());
        for (instance, pending, digest) in open {
            let asked: Vec<_> = instance
                .request
                .permissions
                .iter()
                .map(|(action, resource)| authz::Request {
                    principal: &principal,
                    action,
                    resource,
                })
                .collect();
            let ([], decisions, reads) = authz::decide_all(store, policy, &asked, []).await?;
            match held(&grant, instance.request.revision, &asked, &decisions, latest) {
                Ok(()) => {
                    decided.extend(reads);
                    approved.push((instance, pending, digest));
                }
                Err(error) => _ = first.get_or_insert(Failure::Refused(Error::Grant(error))),
            }
        }
        if approved.is_empty() {
            return Err(first.unwrap_or(Failure::Refused(Error::Instance)));
        }
        let mut sorted = set.digests.clone();
        sorted.sort_unstable();
        let receipts: Vec<Approved> = approved
            .iter()
            .map(|(instance, _, digest)| Approved {
                digest: *digest,
                set: sorted.clone().into_boxed_slice(),
                algorithm: asserted.algorithm(),
                approved: Duration::from_secs(now.estimate().as_secs()),
                possible_clone,
                instance: instance.clone(),
            })
            .collect();
        let action = if possible_clone {
            APPROVE_CLONE_ACTION
        } else {
            APPROVE_ACTION
        };
        let audit = Audit::of(principal.clone(), action, now);
        let instances = receipts.iter().map(|receipt| {
            Value::Array(vec![
                Value::Bytes(receipt.instance.id.as_bytes()),
                Value::Bytes(&receipt.instance.nonce),
                Value::Bytes(&receipt.digest),
            ])
        });
        let value = Value::Array(vec![Value::Bytes(&challenge), Value::Array(instances.collect())]);
        let mut proposal = Proposal::new(self.operation(&challenge), audit, &value, limits)?;
        proposal.decided = Some(agent);
        let ancestors = ancestors.into_iter();
        [
            Dependency::Version(identity_key, identity.version),
            Dependency::Version(anchor_key, anchor.version),
            Dependency::Version(grant_key, record.version),
            Dependency::Policy(grant.policy.clone()),
        ]
        .into_iter()
        .chain(ancestors.map(|(key, grant)| Dependency::Version(key, grant.version)))
        .chain(authz::dependencies(&decided))
        .try_for_each(|read| proposal.read(read))?;
        asserted.propose(rp, &mut proposal, driver)?;
        let mut until = grant.deadline;
        for ((instance, pending, _), receipt) in approved.iter().zip(&receipts) {
            let (expires, data) = (instance.expires, receipt.record()?);
            let version = self.next(Some(&pending.version), &data)?;
            proposal.write(
                self.key(&instance.id),
                Some(&pending.version),
                version,
                Some(expires),
                data,
            )?;
            until = until.min(expires);
        }
        proposal.until(until);
        Ok((proposal, Plan::default(), receipts))
    }

    /// Proposes the denial of the pending instances or grant requests `ids` of one agent by their owner `owner`, at
    /// `now`. One commit writes the denial at the key of each one that is still pending until its end, ends its slots,
    /// and writes the cool-down record of the agent until [`COOL_DOWN`] after `now`. One that ended gets no denial. Its
    /// proposal reads each denied instance and its slots at their versions, so an approval and a denial of one instance
    /// commit at most once together, and the cool-down record at its version, or its absence. Its operation identity
    /// is a digest of the denied instances and their versions, so a server looks up a lost reply by it. Its audit names
    /// the owner and the denied instances, with the action `rsauthnz:approval.deny`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read of each instance, at most
    /// [`PENDING_MAX`], one keyed read of the cool-down record, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Set`] before any read for no identity, more than [`PENDING_MAX`], or an identity twice, and after the
    /// reads for instances of more than one agent. [`Error::Owner`] if `owner` is not the owner of each one. When no
    /// instance is pending, the error of the first one: [`Error::Instance`] if no pending instance has the identity (no
    /// commit wrote it, an approval ended it, or a restore ended it), [`Error::Denied`] if its owner denied it already,
    /// and [`Error::Expired`] at or after its end. [`Error::Record`] for a record with no valid form, [`Error::Time`] for
    /// a reading with no bound, [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    pub async fn deny<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        ids: &[InstanceId],
        now: Reading,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        listed(ids).ok_or(Error::Set)?;
        let latest = now.latest()?;
        let (mut held, mut first) = (Vec::with_capacity(ids.len()), None);
        for id in ids {
            match self.held(store, owner, id, latest).await {
                Ok(pending) => held.push(pending),
                Err(failure) if ended(&failure) => _ = first.get_or_insert(failure),
                Err(failure) => return Err(failure),
            }
        }
        let Some((head, _)) = held.first() else {
            return Err(first.unwrap_or(Failure::Refused(Error::Instance)));
        };
        let (agent, first_id) = (head.holder().0, head.id());
        held.iter()
            .all(|(placed, _)| placed.holder().0 == agent)
            .ok_or(Error::Set)?;
        let cool_key = self.cool_down_key(agent);
        let cooling = store.read(&cool_key).await.map_err(Failure::Store)?;
        let audit = Audit::of(Principal::Human(owner.clone()), DENY_ACTION, now);
        let denied = held.iter().map(|(placed, _)| Value::Bytes(placed.id().as_bytes()));
        let value = Value::Array(denied.collect());
        let mut proposal = Proposal::new(self.denial(&held), audit, &value, self.grants.limits)?;
        proposal.decided = Some(agent.clone());
        let previous = cooling.as_ref().map(|record| &record.version);
        let until = Duration::from_secs(now.estimate().saturating_add(COOL_DOWN).as_secs());
        let cool = cbor::form([
            Value::Text(COOL_DOWN_FORM),
            Value::Bytes(first_id.as_bytes()),
            Value::Unsigned(until.as_secs()),
        ]);
        proposal.write(cool_key, previous, self.next(previous, &cool)?, Some(until), cool)?;
        let mut ends = Duration::MAX;
        for (placed, version) in &held {
            let (id, holder) = (placed.id(), placed.holder());
            let (.., expires) = holder;
            let denied = cbor::form([Value::Text(DENIED_FORM), Value::Bytes(id.as_bytes())]);
            let next = self.next(Some(version), &denied)?;
            proposal.write(self.key(id), Some(version), next, Some(expires), denied)?;
            for (slot, version, _) in self.slots(id, holder) {
                proposal.end(slot, version)?;
            }
            ends = ends.min(expires);
        }
        proposal.until(ends);
        Ok((proposal, Plan::default()))
    }

    /// The pending instance or grant request `id` of `owner` at `latest`, with the version of its record.
    async fn held<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        id: &InstanceId,
        latest: Duration,
    ) -> Result<(Placed, AuthorityVersion), Failure<S::Error>> {
        let record = store.read(&self.key(id)).await.map_err(Failure::Store)?;
        let record = record.ok_or(Error::Instance)?;
        let placed = Placed::parse(&record, self.grants.limits)?;
        (!matches!(placed, Placed::Approved(_))).ok_or(Error::Instance)?;
        let request = placed.request();
        let own = request.is_none_or(|request| request.authority == self.grants.authority);
        (placed.id() == id && own).ok_or(Error::Record)?;
        let (_, pending_owner, .., expires) = placed.holder();
        (pending_owner == owner).ok_or(Error::Owner)?;
        (latest < expires).ok_or(Error::Expired)?;
        Ok((placed, record.version))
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
    /// an instance is a capability for its status: it is a digest of the complete request, with the random identities of
    /// the agent and its owner, and the status tells nothing else.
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
        let latest = now.latest()?;
        let retired_key = retire::key(&self.grants.authority);
        let [record, retired] = store
            .read_keys([&self.key(id), &retired_key])
            .await
            .map_err(Failure::Store)?;
        let record = record.ok_or(Error::Approval)?;
        live(&record, latest).ok_or(Error::Expired)?;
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
        let retired = retire::read(retired.as_ref(), self.grants.limits).map_err(|_| Error::Record)?;
        retired
            .check(approved.algorithm, Some(approved.approved))
            .map_err(Error::Retired)?;
        Ok((approved, record, retired.dependency(retired_key)))
    }

    /// Consumes the approval of the typed operation `operation` of `scope`, which the route builds from its own inputs. For
    /// a permission with a budget, charge the cost of the operation first ([`Operation::cost`], [`Granted::charge`]). The
    /// request of the operation gives the identity of its approval ([`Request::instance`]): it names the agent, the owner,
    /// the revision of the grant, the audience, and each permission of the scope, with the type and each value. The check
    /// reads the approval and the retired set in one store call, and the digest of the instance with this request must be
    /// the approved digest. So a changed value, type, version, or label has no approval. Then the scope holds the
    /// consumption, and its proposal ([`Granted::propose`]) reads the approval at its version and ends it with the changes
    /// of the operation, in one commit. So a second consumption, also at the same time, conflicts, and a crash before the
    /// commit leaves the approval and no operation.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of two keys and two SHA-256 digests of the
    /// request.
    ///
    /// # Errors
    ///
    /// [`Error::Cost`] if the scope holds a charge of another cost than the cost of `operation`, and for a permission with a
    /// budget, if the scope holds no charge or the type has no cost field. [`Error::NotRequired`] if the operation needs no
    /// approval ([`Granted::needs_approval`]). The errors of [`Self::approved`]: after [`Error::Approval`] and
    /// [`Error::Expired`], ask the owner ([`Self::request`]). [`Error::Denied`] if the owner denied it before its end.
    pub async fn consume<S: Store>(
        &self,
        store: &mut S,
        scope: &mut Granted,
        operation: &Operation,
        now: Reading,
    ) -> Result<(), Failure<S::Error>> {
        let request = self.asks(scope, operation)?;
        let id = request.instance()?;
        let (approved, record, retired) = self.read(store, &id, now).await?;
        // The identity is a short digest, so the digest that the owner signed decides.
        let executed = Instance {
            request,
            ..approved.instance
        };
        (executed.digest()? == approved.digest).ok_or(Error::Approval)?;
        let slots = self.slots(&id, executed.holder());
        scope.consumption = Some(Consumption {
            ends: [(self.key(&id), record.version)]
                .into_iter()
                .chain(slots.map(|(key, version, _)| (key, version)))
                .collect(),
            retired,
            expires: executed.expires,
        });
        Ok(())
    }

    /// The operation identity of the approval of the set with the challenge `challenge`: the SHA-256 digest of
    /// `["rsauthnz.approval.operation.2", authority, challenge]`.
    fn operation(&self, challenge: &[u8; 32]) -> OperationId {
        let authority = self.grants.authority.to_cbor();
        OperationId::of([Value::Text(OPERATION_FORM), authority, Value::Bytes(challenge)])
    }

    /// The key of the instance `id`: [`Kind::Approval`] with the SHA-256 digest of `[PENDING_FORM, authority, id]`.
    fn key(&self, id: &InstanceId) -> Key {
        let authority = self.grants.authority.to_cbor();
        Kind::Approval.form_key([Value::Text(PENDING_FORM), authority, Value::Bytes(id.as_bytes())])
    }

    /// The key of the slot `slot` of the pending instances of `holder`: an agent ([`SLOT_FORM`]), or an owner across its
    /// agents ([`OWNER_SLOT_FORM`]). It is [`Kind::Approval`] with the SHA-256 digest of `[form, authority, holder,
    /// slot]`. A restore ends it with the other records of the kind.
    fn slot_key(&self, form: &str, holder: Value<'_>, slot: u8) -> Key {
        let authority = self.grants.authority.to_cbor();
        Kind::Approval.form_key([Value::Text(form), authority, holder, Value::Unsigned(slot.into())])
    }

    /// The slot records of the request `id` of `holder`: `[form, id]` in the slots of its agent, and in the slots of its
    /// owner. The end of the request computes them again.
    fn slots(&self, id: &InstanceId, (agent, owner, slot, owner_slot, _): Holder<'_>) -> [New; 2] {
        [
            (SLOT_FORM, agent.to_cbor(), slot),
            (OWNER_SLOT_FORM, owner.to_cbor(), owner_slot),
        ]
        .map(|(form, holder, slot)| {
            let data = cbor::form([Value::Text(form), Value::Bytes(id.as_bytes())]);
            (self.slot_key(form, holder, slot), self.version(1, &data), data)
        })
    }

    /// Adds to `proposal` the record `data` of the request `id` of `holder`, which replaces the ended record of the version
    /// `previous`, and its slot records, until its end, and the event `kind`, whose member `name` has the identity.
    fn place(
        &self,
        proposal: &mut Proposal,
        (kind, name, id): (event::Type, &str, &InstanceId),
        holder: Holder<'_>,
        previous: Option<&AuthorityVersion>,
        data: Box<[u8]>,
    ) -> Result<(), Error> {
        let (agent, owner, .., expires) = holder;
        proposal.event(
            kind,
            &[
                ("user", owner),
                ("application", agent),
                (name, &id.text()),
                ("expires", &expires.as_secs()),
            ],
        );
        proposal.write(self.key(id), previous, self.next(previous, &data)?, Some(expires), data)?;
        for (key, version, data) in self.slots(id, holder) {
            proposal.write(key, None, version, Some(expires), data)?;
        }
        proposal.until(expires);
        Ok(())
    }

    /// A free slot of `agent`, and a free slot of `owner`.
    async fn free<S: Store>(
        &self,
        store: &mut S,
        agent: &Id<Agent>,
        owner: &Id<Human>,
        random: &mut ChaCha20Rng,
    ) -> Result<(u8, u8), Failure<S::Error>> {
        let slots = core::array::from_fn(|slot| self.slot_key(SLOT_FORM, agent.to_cbor(), slot_index(slot)));
        let slot = free::<S, PENDING_MAX>(store, slots, random)
            .await
            .map_err(Failure::Store)?;
        let slot = slot.ok_or(Error::Pending)?;
        let owner_slot = free(store, self.owner_slots(owner), random)
            .await
            .map_err(Failure::Store)?;
        Ok((slot, owner_slot.ok_or(Error::OwnerPending)?))
    }

    /// The key of each slot of `owner`.
    fn owner_slots(&self, owner: &Id<Human>) -> [Key; OWNER_PENDING_MAX] {
        core::array::from_fn(|slot| self.slot_key(OWNER_SLOT_FORM, owner.to_cbor(), slot_index(slot)))
    }

    /// The key of the cool-down record of `agent`: [`Kind::Approval`] with the SHA-256 digest of
    /// `["rsauthnz.approval.cool-down.1", authority, agent]`. A restore ends it with the other records of the kind.
    fn cool_down_key(&self, agent: &Id<Agent>) -> Key {
        let authority = self.grants.authority.to_cbor();
        Kind::Approval.form_key([Value::Text(COOL_DOWN_FORM), authority, agent.to_cbor()])
    }

    /// The operation identity of the denial of `held`: the SHA-256 digest of `["rsauthnz.approval.denied.2", authority,
    /// [version, …]]`, with the coordinate of the version of each record, which has the digest of its data. It differs from
    /// the identity of their approval, so the lookup of a lost reply gives the outcome of the operation that the server
    /// sent.
    fn denial(&self, held: &[(Placed, AuthorityVersion)]) -> OperationId {
        let versions = held.iter().map(|(_, version)| Value::Bytes(version.coordinate()));
        let authority = self.grants.authority.to_cbor();
        OperationId::of([Value::Text(DENIED_FORM), authority, Value::Array(versions.collect())])
    }

    /// The version of the record `data` that replaces the version `previous`: its count, plus one.
    fn next(&self, previous: Option<&AuthorityVersion>, data: &[u8]) -> Result<AuthorityVersion, Error> {
        let count = previous.map_or(Some(0), AuthorityVersion::count);
        let count = count.and_then(|count| count.checked_add(1)).ok_or(Error::Record)?;
        Ok(self.version(count, data))
    }

    /// The version `count` of the record `data`.
    fn version(&self, count: u64, data: &[u8]) -> AuthorityVersion {
        AuthorityVersion::counted(self.grants.authority.clone(), count, &crypto::sha256(data))
    }
}

/// Whether `latest` is before the end of `record`. Each approval record has an end.
fn live(record: &Record, latest: Duration) -> bool {
    record.end.is_some_and(|end| latest < end)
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

/// The identity that the record `data` of a slot of an owner names.
fn slotted(data: &[u8]) -> Option<InstanceId> {
    let Ok(Value::Array(items)) = cbor::decode(data, Limits::FORM) else {
        return None;
    };
    match items.as_slice() {
        [Value::Text(OWNER_SLOT_FORM), Value::Bytes(id)] => Some(InstanceId((*id).try_into().ok()?)),
        _ => None,
    }
}

/// Whether `data` is the record of a denial.
fn denied(data: &[u8]) -> bool {
    let Ok(Value::Array(items)) = cbor::decode(data, Limits::FORM) else {
        return false;
    };
    matches!(items.as_slice(), [Value::Text(DENIED_FORM), Value::Bytes(_)])
}

/// The read of the cool-down record `record` of an agent at `key`, `["rsauthnz.approval.cool-down.1", id, until]` with
/// the instance `id` that its owner denied. [`Error::CoolDown`] for `latest` before `until`.
fn cooled(key: Key, record: Option<&Record>, latest: Duration) -> Result<Dependency, Error> {
    if let Some(record) = record {
        let value = cbor::decode(&record.data, Limits::FORM).map_err(|_| Error::Record)?;
        let Value::Array(items) = &value else {
            return Err(Error::Record);
        };
        let [Value::Text(COOL_DOWN_FORM), Value::Bytes(_), Value::Unsigned(until)] = items.as_slice() else {
            return Err(Error::Record);
        };
        let until = Duration::from_secs(*until);
        (latest >= until).ok_or(Error::CoolDown(until))?;
    }
    Ok(Dependency::of(key, record))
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
    /// The scope holds a charge of another cost than the operation shows ([`Operation::cost`]). Or a permission has a budget,
    /// and the scope holds no charge ([`Granted::charge`]) or the type of the operation has no cost field.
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
    /// A set names no instance, more than [`PENDING_MAX`], or one instance twice, its instances are of more than one
    /// agent, or its text is not of its form. Or the digest of a set is not the digest of its pending instance. The
    /// agent gives a page link with at most [`PENDING_MAX`] instances of one agent, each once.
    Set,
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
    /// The store holds no approval of the instance or of the operation: no commit wrote it, it is still pending, its
    /// consumption ended it, or a restore ended it. Ask the owner ([`Approvals::request`]).
    Approval,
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
    /// The path of the approval page does not start with `/`, or it has a query, a fragment, a space, or a character
    /// outside ASCII ([`Builder::approval_page`](crate::auth::Builder::approval_page)).
    Page,
    /// A record has no valid form. Restore the store from a snapshot.
    Record,
    /// The reading of the time has no bound. Use a reading with a bound.
    Time(TimeError),
    /// The proposal refuses. The error gives the recovery.
    Transition(transition::Error),
}

crate::store::converts! {
    Error:
        Passkey(passkey::Error),
        Grant(grant::Error),
        Grant(authz::Undecided),
        Time(TimeError),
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
            | Self::Retired(_)
            | Self::NotRequired
            | Self::Cost
            | Self::Type
            | Self::Value(_)
            | Self::Lifetime
            | Self::Reason
            | Self::Wider
            | Self::Set
            | Self::Form
            | Self::Page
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
            Self::Cost => f.write_str("the scope does not charge the cost that the operation shows"),
            Self::Type => f.write_str("no declared type of operation has the identifier and the version"),
            Self::Value(at) => write!(f, "the value at index {at} is missing or outside the kind of its field"),
            Self::Lifetime => f.write_str("the lifetime is zero or too long"),
            Self::Reason => f.write_str("the reason is empty, too long, or fails the text check"),
            Self::Wider => f.write_str("the grant names more than its request"),
            Self::Form => f.write_str("the bytes are not the form of an approval request, or a form is too long"),
            Self::Instance => f.write_str("no pending approval instance has the identity"),
            Self::Set => f.write_str("the set is not of one to 8 pending instances of one agent, each once"),
            Self::Expired => f.write_str("the approval instance or the scope ended"),
            Self::Pending => f.write_str("the agent holds the most pending approval instances"),
            Self::OwnerPending => f.write_str("the owner holds the most pending approval instances"),
            Self::Denied => f.write_str("the owner denied the approval instance"),
            Self::CoolDown(until) => write!(
                f,
                "the owner denied a request of the agent: ask again at {}",
                until.as_secs()
            ),
            Self::Approval => f.write_str("the store holds no approval of the operation"),
            Self::Passkey(error) => write!(f, "the passkey assertion refused: {error}"),
            Self::Owner => f.write_str("the passkey or the session is of another account than the owner"),
            Self::Grant(error) => write!(f, "the grant refused: {error}"),
            Self::Retired(primitive) => write!(f, "the authority retired {primitive:?}"),
            Self::Page => f.write_str("the path of the approval page is not a path with no query and no fragment"),
            Self::Record => f.write_str("an approval record has no valid form"),
            Self::Time(error) => write!(f, "the time refused: {error}"),
            Self::Transition(error) => write!(f, "the proposal refused: {error}"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation of approval that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;

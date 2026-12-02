//! Operation approval: the human owner of an agent approves one exact operation of the agent with a passkey, once.
//!
//! A permission of a grant can require approval of each operation ([`grant::Approval::Required`]), or of each operation
//! whose cost is over the threshold of its budget ([`grant::Approval::Above`]). The check of the request of the agent gives its scope
//! ([`Granted`]), whose [`Granted::needs_approval`] says whether the operation needs an approval. Then the agent asks
//! for an approval of the operation:
//!
//! 1. The agent gives a canonical description of the operation that the application defines, of at most
//!    [`DESCRIPTION_BYTES_MAX`] bytes, its cost for a permission with a budget, and a lifetime of at most
//!    [`LIFETIME_MAX`] ([`Approvals::request`]). The request names the grant (its owner, its agent, and its revision),
//!    the audience of the credential of the agent, the action on the resource, the end, the cost, and the
//!    description.
//! 2. One commit writes a pending instance: its own random identity of [`INSTANCE_BYTES`] bytes, a nonce of
//!    [`NONCE_BYTES`] random bytes, and the complete request. The commit reads the identity of the agent, its grant,
//!    and the policy version of the scope, so a revocation or a change before it refuses. The instance takes one of
//!    the [`PENDING_MAX`] slots of its agent until its consumption or its end, so the next request refuses with
//!    [`Error::Pending`] when the agent holds each slot.
//! 3. The challenge of the WebAuthn assertion of the owner is the SHA-256 digest of the instance identity, the nonce,
//!    and the complete request, under the domain `rsauthnz.approval.challenge.1` ([`challenge`]). Two requests with
//!    identical descriptions get different instances, so different challenges, and an assertion for one instance
//!    cannot approve another. An auditor who has the description and the fields of the instance calculates again what
//!    the assertion signed.
//!
//! 4. The owner reads the instance on the approval page of the application ([`Approvals::instance`]), and approves
//!    with a passkey assertion with user verification over the challenge ([`Approvals::approve`]). The check takes the
//!    assertion, the current grant, and the current authority of the owner. One commit consumes the pending instance
//!    and records the one-use approval of its digest, with the algorithm of the passkey, the time of the approval, and
//!    the possible-clone signal of the passkey. The receipt ([`Approved`]) binds the instance identity, the nonce, and
//!    the digest.
//! 5. Each later check of the approval ([`Approvals::approved`]) reads the retired set of the authority: an approval
//!    whose passkey has a retired algorithm refuses, unless it is from before the time of compromise of the
//!    retirement.
//! 6. The operation consumes the approval in its own commit ([`Approvals::consume`]): the check compares the digest
//!    of the operation that executes, with the cost that its route charged ([`Granted::charge`]), with the approved
//!    digest. The scope then proposes the operation with the end of the approval ([`Granted::propose`]). So the
//!    approval and the operation commit together or not at all, a scope that needs an approval proposes nothing
//!    without one, and an approval of one cost never approves another.
//!
//! WebAuthn does not show the operation to the human: the page of the application does. The guarantee is that the
//! signed digest is the digest of the operation that executes, not that the human read it.
//!
//! A pending instance and an approval are not authority anchors: their consumption writes no journal entry, and a
//! restore ends each pending instance and each approval.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscrypto::ChaCha20Rng;

use crate::agent::Identity;
use crate::authz::{Granted, Policy};
use crate::cbor::{self, Value};
use crate::crypto::{self, Algorithm, Primitive};
use crate::grant::{self, Grant, Grants};
use crate::id::{Action, Agent, Audience, Authority, AuthorityVersion, Human, Id, Principal, Resource};
use crate::limits::Limits;
use crate::passkey::{self, Assertion, RelyingParty};
use crate::retire;
use crate::store::driver::{Driver, Plan};
use crate::store::{Kind, READ_KEYS_MAX, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Change, Dependency, Key, OperationId, Proposal, Recover, Recovery};

/// The most bytes of the description of an operation. The default [`Limits`] hold each form of this module with a
/// description of this size: a request, a record, and a challenge form.
pub const DESCRIPTION_BYTES_MAX: usize = 4 * 1024;

/// The longest lifetime of a pending instance: 5 minutes.
pub const LIFETIME_MAX: Duration = Duration::from_secs(5 * 60);

/// The most pending instances of one agent: 8. An instance holds one slot of its agent from its request until its
/// consumption or its end, also after its approval. A restore ends each slot with its instance.
pub const PENDING_MAX: usize = 8;

// A request reads the slots of its agent in calls of `READ_KEYS_MAX` keys, and an instance keeps its slot in one byte.
const _: () = assert!(PENDING_MAX.is_multiple_of(READ_KEYS_MAX) && PENDING_MAX <= 256);

/// The bytes of the identity of an instance.
pub const INSTANCE_BYTES: usize = 16;

/// The bytes of the nonce of an instance.
pub const NONCE_BYTES: usize = 32;

/// The name of the form of a request.
const REQUEST_FORM: &str = "rsauthnz.approval.request.2";

/// The domain of a challenge.
const CHALLENGE_FORM: &str = "rsauthnz.approval.challenge.1";

/// The name of the form of a pending instance record, and the domain of its key.
const PENDING_FORM: &str = "rsauthnz.approval.pending.2";

/// The name of the form of an approval record.
const APPROVED_FORM: &str = "rsauthnz.approval.approved.2";

/// The name of the form of a slot record, and the domain of its key.
const SLOT_FORM: &str = "rsauthnz.approval.slot.1";

/// The domain of the operation identity of an approval.
const OPERATION_FORM: &str = "rsauthnz.approval.operation.1";

/// The actions of the audit records of a request, of an approval, and of an approval with the possible-clone signal.
const REQUEST_ACTION: &str = "approval.request";
const APPROVE_ACTION: &str = "approval.approve";
const APPROVE_CLONE_ACTION: &str = "approval.approve.possible-clone";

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

/// The complete request of an approval: the grant, the audience, the action on the resource, the end, the cost, and the
/// description of the operation. Its canonical CBOR form ([`Self::form`]) is the request that the challenge binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The authority of the grant.
    pub authority: Id<Authority>,
    /// The agent of the grant, which asks.
    pub agent: Id<Agent>,
    /// The human owner of the agent, who approves.
    pub owner: Id<Human>,
    /// The revision of the grant.
    pub revision: u64,
    /// The audience of the credential of the agent: the verifier that executes the operation.
    pub audience: Id<Audience>,
    /// The action of the operation.
    pub action: Id<Action>,
    /// The resource of the operation.
    pub resource: Id<Resource>,
    /// The end of the instance, as the time since the Unix epoch in whole seconds.
    pub expires: Duration,
    /// The cost of the operation in the smallest step of the unit of the budget of the permission, or `None` for a
    /// permission with no budget.
    pub cost: Option<u64>,
    /// The canonical description of the operation, which the application defines.
    pub description: Box<[u8]>,
}

impl Request {
    /// The canonical CBOR form `["rsauthnz.approval.request.2", authority, agent, owner, revision, audience, action,
    /// resource, expires, cost, description]`, with `expires` in seconds since the Unix epoch, and a null cost for no
    /// cost.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Description`] for a description that is empty or longer than [`DESCRIPTION_BYTES_MAX`], and
    /// [`Error::Form`] for a request with no form within [`Limits::default`], such as one with identifiers that are
    /// too long.
    pub fn form(&self) -> Result<Vec<u8>, Error> {
        description_valid(&self.description)?;
        let form = Value::Array(vec![
            Value::Text(REQUEST_FORM),
            self.authority.to_cbor(),
            self.agent.to_cbor(),
            self.owner.to_cbor(),
            Value::Unsigned(self.revision),
            self.audience.to_cbor(),
            self.action.to_cbor(),
            self.resource.to_cbor(),
            Value::Unsigned(self.expires.as_secs()),
            self.cost.map_or(Value::Null, Value::Unsigned),
            Value::Bytes(&self.description),
        ]);
        cbor::encode(&form, Limits::default()).map_err(|_| Error::Form)
    }

    /// The request of the canonical form `form`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Form`] for bytes that are not the canonical form of a request, and [`Error::Description`] for a
    /// description that is empty or longer than [`DESCRIPTION_BYTES_MAX`].
    pub fn parse(form: &[u8]) -> Result<Self, Error> {
        let value = cbor::decode(form, Limits::default()).map_err(|_| Error::Form)?;
        let Value::Array(items) = &value else {
            return Err(Error::Form);
        };
        let [
            Value::Text(REQUEST_FORM),
            authority,
            agent,
            owner,
            Value::Unsigned(revision),
            audience,
            action,
            resource,
            Value::Unsigned(expires),
            cost,
            Value::Bytes(description),
        ] = items.as_slice()
        else {
            return Err(Error::Form);
        };
        let cost = match cost {
            Value::Null => None,
            Value::Unsigned(cost) => Some(*cost),
            _ => return Err(Error::Form),
        };
        description_valid(description)?;
        Ok(Self {
            authority: id(authority)?,
            agent: id(agent)?,
            owner: id(owner)?,
            revision: *revision,
            audience: id(audience)?,
            action: id(action)?,
            resource: id(resource)?,
            expires: Duration::from_secs(*expires),
            cost,
            description: (*description).into(),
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

    /// The record form `[form, id, nonce, slot, request]`, or [`Error::Form`] if it is not within [`Limits::default`],
    /// which each read of it takes.
    fn record(&self) -> Result<Box<[u8]>, Error> {
        let form = self.request.form()?;
        let record = Value::Array(vec![
            Value::Text(PENDING_FORM),
            Value::Bytes(self.id.as_bytes()),
            Value::Bytes(&self.nonce),
            Value::Unsigned(self.slot.into()),
            Value::Bytes(&form),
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
            Value::Bytes(form),
        ] = items.as_slice()
        else {
            return None;
        };
        Some(Self {
            id: InstanceId((*id).try_into().ok()?),
            nonce: (*nonce).try_into().ok()?,
            request: Request::parse(form).ok()?,
            slot: slot_of(*slot)?,
        })
    }
}

/// A one-use approval of an instance by its owner, as its commit records it: the receipt that binds the instance
/// identity, the nonce, and the digest that the assertion signed, with the algorithm of the passkey, the time of the
/// approval, and the possible-clone signal. An auditor with the description calculates the digest again
/// ([`challenge`]).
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
    /// The record form `[form, id, nonce, slot, request, digest, algorithm, approved, possible_clone]`, or
    /// [`Error::Form`] if it is not within [`Limits::default`].
    fn record(&self) -> Result<Box<[u8]>, Error> {
        let form = self.instance.request.form()?;
        let record = Value::Array(vec![
            Value::Text(APPROVED_FORM),
            Value::Bytes(self.instance.id.as_bytes()),
            Value::Bytes(&self.instance.nonce),
            Value::Unsigned(self.instance.slot.into()),
            Value::Bytes(&form),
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
            Value::Bytes(form),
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
                request: Request::parse(form).ok()?,
                slot: slot_of(*slot)?,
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
    retired: Dependency,
    expires: Duration,
}

impl Consumption {
    /// Adds to `proposal` the read of the approval and of its slot at their versions and of the retired set, the end of
    /// the approval and of its slot, and the end of the proposal at the end of the approval.
    pub(crate) fn apply(&self, proposal: &mut Proposal) -> Result<(), transition::Error> {
        let (slot, version) = &self.slot;
        proposal.read(Dependency::Version(self.key.clone(), self.version.clone()))?;
        proposal.read(Dependency::Version(slot.clone(), version.clone()))?;
        proposal.read(self.retired.clone())?;
        proposal.change(Change::End(self.key.clone()))?;
        proposal.change(Change::End(slot.clone()))?;
        proposal.until(self.expires);
        Ok(())
    }
}

/// The WebAuthn challenge of the instance `id` with the nonce `nonce` for the canonical request `request`
/// ([`Request::form`]): the SHA-256 digest of the canonical CBOR form `["rsauthnz.approval.challenge.1", id, nonce,
/// request]`. An auditor with the description and the fields of the instance calculates it again.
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

    /// Proposes a pending instance of the approval of the operation of `granted` with the canonical description
    /// `description` and the cost `cost`, which ends `lifetime` after `now`, or at the end of the scope when that is
    /// earlier. The agent states the cost of a permission with a budget, and the consumption compares it with the cost
    /// that the route of the operation charges ([`Self::consume`]). The checks of
    /// the bounds come first, before any read or digest. Then the request reads the [`PENDING_MAX`] slots of the agent,
    /// and the instance takes a free one at random, so two concurrent requests seldom take the same slot. The instance
    /// has a new random identity and nonce from `random`. The proposal reads the identity of the agent, its grant, and
    /// the policy version of the scope ([`Granted::propose`]), so a revocation or a change of the grant before the
    /// commit refuses it. It reads the absence of the slot and writes it, so a concurrent request that took the slot
    /// makes the commit conflict, and the agent never holds more than [`PENDING_MAX`] instances. Its audit names the
    /// agent as the actor, its owner, and the action `rsauthnz:approval.request`. Commit the proposal with the plan; the
    /// instance serves only after the accepted commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The checks of the bounds, [`PENDING_MAX`] keyed reads in
    /// calls of [`READ_KEYS_MAX`] keys, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Cost`] for a cost of a permission with no budget, or no cost of a permission with a budget.
    /// [`Error::NotRequired`] if the operation needs no approval: the permission has no mark, or `cost` is not over
    /// its threshold. [`Error::Description`] for a
    /// description that is empty or longer than [`DESCRIPTION_BYTES_MAX`], and [`Error::Lifetime`] for a lifetime that
    /// is zero or longer than [`LIFETIME_MAX`]. [`Error::Expired`] if the scope ends at or before `now`.
    /// [`Error::Pending`] if the agent holds [`PENDING_MAX`] instances. [`Error::Form`] for a request with no record
    /// within [`Limits::default`], such as one with identifiers that are too long. [`Error::Time`] for a reading with no
    /// bound, [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the scope, the description, the cost, the lifetime, the time, and the random source are each one input of one request"
    )]
    pub async fn request<S: Store>(
        &self,
        store: &mut S,
        granted: &Granted,
        description: &[u8],
        cost: Option<u64>,
        lifetime: Duration,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Instance), Failure<S::Error>> {
        (granted.budget().is_some() == cost.is_some()).ok_or(Error::Cost)?;
        granted.approval().needs(cost).ok_or(Error::NotRequired)?;
        description_valid(description)?;
        (!lifetime.is_zero() && lifetime <= LIFETIME_MAX).ok_or(Error::Lifetime)?;
        let latest = now.latest().map_err(Error::Time)?;
        (latest < granted.deadline()).ok_or(Error::Expired)?;
        let expires = now.estimate().saturating_add(lifetime).min(granted.deadline());
        let expires = Duration::from_secs(expires.as_secs());
        let slot = self.free(store, granted.agent(), random).await?;
        let instance = Instance {
            id: InstanceId(draw(random)),
            nonce: draw(random),
            slot,
            request: Request {
                authority: self.grants.authority.clone(),
                agent: granted.agent().clone(),
                owner: granted.owner().clone(),
                revision: granted.revision(),
                audience: granted.audience().clone(),
                action: granted.action().clone(),
                resource: granted.resource().clone(),
                expires,
                cost,
                description: description.into(),
            },
        };
        let key = self.key(&instance.id);
        let slot = self.slot_key(granted.agent(), slot);
        let action = Id::new("rsauthnz", REQUEST_ACTION).expect("the action is a valid identifier");
        let request = Value::Bytes(instance.id.as_bytes());
        let mut proposal = granted
            .proposal(OperationId::random(random), action, request, now)
            .map_err(Error::Transition)?;
        let data = instance.record()?;
        let writes = [
            (key, self.version(1, &data), data),
            (slot, self.slot_version(&instance.id), slot_record(&instance.id)),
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

    /// A free slot of the pending instances of `agent`: the first free one from a random start. Each read takes
    /// [`READ_KEYS_MAX`] slots. The commit reads the absence of the slot again, so a read here needs no common state.
    async fn free<S: Store>(
        &self,
        store: &mut S,
        agent: &Id<Agent>,
        random: &mut ChaCha20Rng,
    ) -> Result<u8, Failure<S::Error>> {
        let keys: [Key; PENDING_MAX] = core::array::from_fn(|slot| self.slot_key(agent, slot_index(slot)));
        let mut free = [false; PENDING_MAX];
        let refs = keys.each_ref();
        let (batches, _) = refs.as_chunks::<READ_KEYS_MAX>();
        for (batch, flags) in batches.iter().zip(free.as_chunks_mut::<READ_KEYS_MAX>().0) {
            let records = store.read_keys(*batch).await.map_err(Failure::Store)?;
            for (flag, record) in flags.iter_mut().zip(records) {
                *flag = record.is_none();
            }
        }
        let start = usize::from(draw::<1>(random)[0]);
        let slot = (0..PENDING_MAX)
            .map(|step| (start + step) % PENDING_MAX)
            .find(|&slot| free[slot])
            .ok_or(Error::Pending)?;
        Ok(slot_index(slot))
    }

    /// The pending instance `id` at `now`, for the approval page of its owner: it shows the description and takes the
    /// challenge for the assertion.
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
    ///   another challenge, also of another instance with an identical description, and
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
        let [identity, record] = store
            .read_keys([&identity_key, &grant_key])
            .await
            .map_err(Failure::Store)?;
        let identity = identity.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let current = Identity::parse(&request.agent, &identity, limits).ok_or(Error::Record)?;
        (current.owner == request.owner).ok_or(Error::Grant(grant::Error::Owner))?;
        let record = record.ok_or(Error::Grant(grant::Error::NoGrant))?;
        let grant = Grant::parse(&record, limits)
            .filter(|grant| grant.agent == request.agent && grant.owner == request.owner)
            .ok_or(Error::Record)?;
        self.current(&grant, request, policy, latest)?;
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
            Dependency::Version(grant_key, record.version),
            Dependency::Policy(grant.policy.clone()),
        ]
        .into_iter()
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
    /// or a restore ended it. [`Error::Expired`] at or after its end. The other errors of [`Self::approved`].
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
        let approved = Approved::parse(&record.data).ok_or_else(|| match Instance::parse(&record.data) {
            Some(_) => Error::Approval,
            None => Error::Record,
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

    /// Consumes the approval of the instance `id` with the operation of `scope`, whose canonical description is
    /// `description`: the bytes of the operation that executes. For a permission with a budget, charge the cost of the
    /// operation first ([`Granted::charge`]). The check reads the approval and the retired set in one store call. The
    /// approval must be of the agent, the owner, the revision of the grant, the audience, and the action on the
    /// resource of the scope, and the digest of its request with `description` and the charged cost must be the
    /// approved digest. Then the scope holds the consumption, and its proposal ([`Granted::propose`]) reads the approval at its
    /// version and ends it with the changes of the operation, in one commit. So a second consumption, also at the same
    /// time, conflicts, and a crash before the commit leaves the approval and no operation.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of two keys and one SHA-256 digest of the
    /// request.
    ///
    /// # Errors
    ///
    /// [`Error::Cost`] for a permission with a budget and no charge in the scope. [`Error::NotRequired`] if the
    /// operation needs no approval ([`Granted::needs_approval`]), and [`Error::Description`] for a description that is
    /// empty or longer than [`DESCRIPTION_BYTES_MAX`]. The errors of [`Self::approved`]. [`Error::Operation`] if the
    /// operation is not the approved one: another agent, owner, audience, action, resource, cost, or description. [`Error::Grant`] with [`grant::Error::Revision`] for another revision of the grant.
    pub async fn consume<S: Store>(
        &self,
        store: &mut S,
        scope: &mut Granted,
        id: &InstanceId,
        description: &[u8],
        now: Reading,
    ) -> Result<(), Failure<S::Error>> {
        (scope.budget().is_none() || scope.cost().is_some()).ok_or(Error::Cost)?;
        scope.needs_approval().ok_or(Error::NotRequired)?;
        description_valid(description)?;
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
            cost: scope.cost(),
            description: description.into(),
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
            retired,
            expires: request.expires,
        });
        Ok(())
    }

    /// Checks that `grant` is still the grant of `request` at `latest`, and that `policy` permits its owner the action
    /// on the resource now.
    fn current(
        &self,
        grant: &Grant,
        request: &Request,
        policy: &(impl Policy + ?Sized),
        latest: Duration,
    ) -> Result<(), Error> {
        (grant.revision == request.revision).ok_or(Error::Grant(grant::Error::Revision))?;
        (latest < grant.deadline).ok_or(Error::Grant(grant::Error::Expired))?;
        let audience = grant.audiences.contains(&request.audience);
        audience.ok_or(Error::Grant(grant::Error::Audience))?;
        let marked = grant.permissions.iter().any(|permission| {
            permission.resource == request.resource
                && permission.action == request.action
                && permission.approval.needs(request.cost)
        });
        marked.ok_or(Error::Grant(grant::Error::Permission))?;
        (*policy.version() == grant.policy).ok_or(Error::Grant(grant::Error::Policy))?;
        let owner = Principal::Human(request.owner.clone());
        let permit = grant::permit(policy, &owner, &request.resource, &request.action, latest);
        permit.map(|_| ()).ok_or(Error::Grant(grant::Error::Authority))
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

    /// The key of the instance `id`: [`Kind::Approval`] with the SHA-256 digest of `["rsauthnz.approval.pending.2",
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
/// instance, and [`Error::Record`] for another form.
fn pending(record: &Record) -> Result<Instance, Error> {
    Instance::parse(&record.data).ok_or_else(|| match Approved::parse(&record.data) {
        Some(_) => Error::Instance,
        None => Error::Record,
    })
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

/// The identifier of the CBOR value `value`, or [`Error::Form`].
fn id<K: crate::id::Kind>(value: &Value<'_>) -> Result<Id<K>, Error> {
    Id::from_cbor(value).map_err(|_| Error::Form)
}

/// Refuses a description that is empty or longer than [`DESCRIPTION_BYTES_MAX`].
fn description_valid(description: &[u8]) -> Result<(), Error> {
    (1..=DESCRIPTION_BYTES_MAX)
        .contains(&description.len())
        .ok_or(Error::Description)
}

/// `N` random bytes of `random`.
fn draw<const N: usize>(random: &mut ChaCha20Rng) -> [u8; N] {
    let mut bytes = [0; N];
    random.fill_bytes(&mut bytes);
    bytes
}

/// The cause of a refused operation of approval. No error holds a byte of a description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The operation needs no approval: the permission has no mark, or the cost is not over its threshold. The
    /// operation runs with its scope alone.
    NotRequired,
    /// The request states a cost for a permission with no budget, or no cost for a permission with a budget, or the
    /// scope holds no charge of the cost of the operation ([`Granted::charge`]).
    Cost,
    /// The description is empty or longer than [`DESCRIPTION_BYTES_MAX`].
    Description,
    /// The lifetime is zero or longer than [`LIFETIME_MAX`].
    Lifetime,
    /// The bytes are not the canonical form of a request, or a request or its record has no form within
    /// [`Limits::default`], such as for identifiers that are too long.
    Form,
    /// No pending instance has the identity, or its text is not of its form. The agent asks again.
    Instance,
    /// The end of the instance or of the scope passed. The agent asks again.
    Expired,
    /// The agent holds [`PENDING_MAX`] instances. Each ends at its consumption or its end, and then the agent asks
    /// again.
    Pending,
    /// The store holds no approval of the instance: it is still pending, its consumption ended it, or a restore ended
    /// it.
    Approval,
    /// The operation is not the operation of the approval: another agent, owner, audience, action, resource, or
    /// description.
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
            Self::Instance | Self::Expired | Self::Pending | Self::Approval => Recovery::Restart,
            Self::Transition(error) => error.recovery(),
            Self::Passkey(error) => error.recovery(),
            Self::Grant(error) => error.recovery(),
            Self::Owner
            | Self::Operation
            | Self::Retired(_)
            | Self::NotRequired
            | Self::Cost
            | Self::Description
            | Self::Lifetime
            | Self::Form
            | Self::Record
            | Self::Time(_) => Recovery::Refuse,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRequired => f.write_str("the operation needs no approval"),
            Self::Cost => f.write_str("the cost does not fit the budget of the permission"),
            Self::Description => f.write_str("the description is empty or too long"),
            Self::Lifetime => f.write_str("the lifetime is zero or too long"),
            Self::Form => f.write_str("the bytes are not the form of an approval request, or a form is too long"),
            Self::Instance => f.write_str("no pending approval instance has the identity"),
            Self::Expired => f.write_str("the approval instance or the scope ended"),
            Self::Pending => f.write_str("the agent holds the most pending approval instances"),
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

/// The failure of an operation of approval that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;

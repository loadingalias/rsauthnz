//! Grant requests: an enrolled agent asks its owner for a grant, with a reason ([`Approvals::ask`]).
//!
//! The agent proves its key over the canonical form of the request ([`ask_statement`]), so it needs no credential, and
//! it gets none. One commit writes the pending request at the key of an approval instance. It takes a slot of the agent
//! and a slot of the owner from the slots of the pending approval instances, and it reads the cool-down record of the
//! agent. So a grant request and the approval instances of one agent share [`PENDING_MAX`] slots, the instances of one
//! owner share [`OWNER_PENDING_MAX`], and a denial of either kind cools both. The identity of the request is a digest of
//! the nonce of the agent, so a second send after a lost response is the same operation.
//!
//! The owner reviews the request ([`Approvals::asked`]) and approves it, or a narrower grant, as each grant is issued:
//! with a fresh user verification ([`Approvals::grant_asked`]). The grant keeps only what the owner holds now, and the
//! allowance of the grant that it replaces. The commit of the approval issues the grant and ends the request and its slots. The owner can deny the request as an
//! approval instance ([`Approvals::deny`]). The agent reads the outcome with [`Approvals::ask_status`].

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use rscrypto::ChaCha20Rng;

use super::{
    Approvals, Error, Failure, Holder, INSTANCE_BYTES, InstanceId, Status, TEXT_BYTES_MAX, cooled, owner_slot_of,
    slot_of,
};
use crate::account::Fresh;
use crate::agent::Identity;
use crate::authz::Policy;
use crate::cbor::{self, Value};
use crate::cose::{Key as CoseKey, PublicKey, TrustedKey};
use crate::credential;
use crate::crypto::Algorithm;
use crate::event::Type;
use crate::grant::{self, Allowance, Draft, Grant, Permission, parse_permissions, permissions_form};
use crate::id::{Agent, Audience, Authority, AuthorityVersion, Human, Id, Principal};
use crate::limits::{Limits, SignatureBudget};
use crate::store::driver::{Driver, Plan};
use crate::store::{Record, Store};
use crate::text;
use crate::time::Reading;
use crate::transition::{Audit, Dependency, OperationId, Proposal};

/// The longest life of a grant request: 24 hours. The owner can answer later in the day, and the shared slots bound
/// the requests that wait.
pub const ASK_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The first item of the statement and of the record of a pending request, and the domain of its identity.
const ASK_FORM: &str = "rsauthnz.approval.ask.1";

/// The first item of the record of a request that its owner approved.
const GRANTED_FORM: &str = "rsauthnz.approval.granted.1";

/// The action of the audit record of a request.
const ASK_ACTION: &str = "approval.ask";

/// The bytes that the proof of a grant request binds ([`Ask::proof`]): the canonical CBOR form
/// `["rsauthnz.approval.ask.1", authority, agent, audiences, permissions, deadline, reason]`, with each permission in
/// the form of a grant record and the deadline in whole seconds.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn ask_statement(authority: &Id<Authority>, agent: &Id<Agent>, draft: &Draft<'_>, reason: &str) -> Vec<u8> {
    cbor::form([
        Value::Text(ASK_FORM),
        authority.to_cbor(),
        agent.to_cbor(),
        Value::Array(draft.audiences.iter().map(Id::to_cbor).collect()),
        permissions_form(draft.permissions),
        Value::Unsigned(draft.deadline.as_secs()),
        Value::Text(reason),
    ])
    .into_vec()
}

/// The request of an agent for a grant ([`Approvals::ask`]).
#[derive(Clone, Copy, Debug)]
pub struct Ask<'a> {
    /// The agent, which asks for itself.
    pub agent: &'a Id<Agent>,
    /// The grant that the agent asks for.
    pub draft: Draft<'a>,
    /// Why the agent asks: at most [`TEXT_BYTES_MAX`] bytes that pass the [text check](crate::text::check).
    pub reason: &'a str,
    /// 32 random bytes of the agent. After a lost response, send the same request with the same nonce: it is the same
    /// request.
    pub nonce: &'a [u8; 32],
    /// The proof of possession of the current key of the agent ([`credential::ProofDraft`]) over the bytes of
    /// [`ask_statement`], for the audience of the authority in its text form, with the nonce as its challenge.
    pub proof: &'a [u8],
}

/// A pending grant request, for the review of its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// The identity of the request.
    pub id: InstanceId,
    /// The agent that asks.
    pub agent: Id<Agent>,
    /// The name of the agent at the request.
    pub name: String,
    /// The human owner of the agent, who approves.
    pub owner: Id<Human>,
    /// The services that the agent asks to reach.
    pub audiences: Vec<Id<Audience>>,
    /// The permissions that the agent asks for.
    pub permissions: Vec<Permission>,
    /// The end of the grant that the agent asks for, as the time since the Unix epoch in whole seconds.
    pub deadline: Duration,
    /// What the current grant of the agent lets it give child agents, which the approval keeps. Only
    /// [`Approvals::asked`] reads it, so it is `None` in the answer of [`Approvals::ask`] and in a list.
    pub allowance: Option<Allowance>,
    /// Why the agent asks.
    pub reason: String,
    /// The end of the request, as the time since the Unix epoch in whole seconds.
    pub expires: Duration,
    slot: u8,
    owner_slot: u8,
}

impl Asked {
    /// The grant that the agent asks for, with the allowance that the agent has now.
    #[must_use]
    pub fn draft(&self) -> Draft<'_> {
        Draft {
            audiences: &self.audiences,
            permissions: &self.permissions,
            deadline: self.deadline,
            allowance: self.allowance,
        }
    }

    /// What the request holds.
    pub(super) const fn holder(&self) -> Holder<'_> {
        (&self.agent, &self.owner, self.slot, self.owner_slot, self.expires)
    }

    /// The record form `[form, id, slot, owner_slot, agent, name, owner, audiences, permissions, deadline, reason,
    /// expires]`.
    fn record(&self) -> Box<[u8]> {
        cbor::form([
            Value::Text(ASK_FORM),
            Value::Bytes(self.id.as_bytes()),
            Value::Unsigned(self.slot.into()),
            Value::Unsigned(self.owner_slot.into()),
            self.agent.to_cbor(),
            Value::Text(&self.name),
            self.owner.to_cbor(),
            Value::Array(self.audiences.iter().map(Id::to_cbor).collect()),
            permissions_form(&self.permissions),
            Value::Unsigned(self.deadline.as_secs()),
            Value::Text(&self.reason),
            Value::Unsigned(self.expires.as_secs()),
        ])
    }

    /// The request of the record form `data`, or `None` for another form, or for more audiences or permissions than
    /// `limits` permit.
    pub(super) fn parse(data: &[u8], limits: Limits) -> Option<Self> {
        let value = cbor::decode(data, limits).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let [
            Value::Text(ASK_FORM),
            Value::Bytes(id),
            Value::Unsigned(slot),
            Value::Unsigned(owner_slot),
            agent,
            Value::Text(name),
            owner,
            Value::Array(audiences),
            Value::Array(permissions),
            Value::Unsigned(deadline),
            Value::Text(reason),
            Value::Unsigned(expires),
        ] = items.as_slice()
        else {
            return None;
        };
        (audiences.len() <= limits.audiences && permissions.len() <= limits.permissions).then_some(())?;
        Some(Self {
            id: InstanceId((*id).try_into().ok()?),
            agent: Id::from_cbor(agent).ok()?,
            name: (*name).into(),
            owner: Id::from_cbor(owner).ok()?,
            audiences: audiences
                .iter()
                .map(|audience| Id::from_cbor(audience).ok())
                .collect::<Option<_>>()?,
            permissions: parse_permissions(permissions)?,
            deadline: Duration::from_secs(*deadline),
            allowance: None,
            reason: (*reason).into(),
            expires: Duration::from_secs(*expires),
            slot: slot_of(*slot)?,
            owner_slot: owner_slot_of(*owner_slot)?,
        })
    }
}

/// Whether `data` is the record of a grant request, pending or approved.
pub(super) fn is_ask(data: &[u8]) -> bool {
    let Ok(Value::Array(items)) = cbor::decode(data, Limits::default()) else {
        return false;
    };
    matches!(items.first(), Some(Value::Text(ASK_FORM | GRANTED_FORM)))
}

impl Approvals {
    /// Proposes the grant request `ask` of an agent at `now`. The checks of the bounds come first: the reason, the
    /// deadline, the audiences, and the permissions. Then one read takes the identity of the agent, its cool-down
    /// record, and the request of the same nonce, and the proof must verify with the current key of the agent. A
    /// second send of a pending request keeps its slots, so its commit gives the outcome of the first. The request takes a free slot of the agent
    /// and of its owner, as [`Self::request`] does, and it ends after [`ASK_LIFETIME`], or at the deadline that it asks
    /// for when that is earlier. The proposal reads the identity and the anchor of the owner at their versions, so a
    /// revocation or a stop before the commit refuses it, and the cool-down record and the slots as
    /// [`Self::request`] does. Its operation identity is a digest of the nonce, and its audit names the agent with the
    /// action `rsauthnz:approval.ask`. The request serves only after the accepted commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The text check of the reason, one signature check, the
    /// read of two keys, the read of the anchor, the reads of the slots, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Reason`] for a reason that is empty, longer than [`TEXT_BYTES_MAX`], or fails the text check.
    /// [`Error::Grant`] for a draft that [`Grants::issue`](grant::Grants::issue) refuses before its reads, with
    /// [`grant::Error::NotEnrolled`] for an agent with no identity, or one that a stop ended, with
    /// [`grant::Error::Credential`] for a proof that does not verify with its current key, and with
    /// [`grant::Error::Child`] for a child. [`Error::CoolDown`], [`Error::Pending`], and [`Error::OwnerPending`] as for
    /// [`Self::request`]. [`Error::Record`] for a record with no valid form, [`Error::Time`] for a reading with no bound,
    /// [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    pub async fn ask<S: Store>(
        &self,
        store: &mut S,
        ask: Ask<'_>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan, Asked), Failure<S::Error>> {
        let (authority, limits) = (&self.grants.authority, self.grants.limits);
        let valid = !ask.reason.is_empty() && ask.reason.len() <= TEXT_BYTES_MAX && text::check(ask.reason).is_ok();
        valid.ok_or(Error::Reason)?;
        let deadline = self.grants.deadline(&ask.draft, now)?;
        let latest = now.latest()?;
        let operation = self.ask_operation(ask.agent, ask.nonce);
        let id = InstanceId(
            *operation
                .as_bytes()
                .first_chunk::<INSTANCE_BYTES>()
                .expect("an operation identity of a digest has 32 bytes"),
        );
        let identity_key = self.grants.agents.agent_key(ask.agent);
        let cool_key = self.cool_down_key(ask.agent);
        let [identity, cooling, earlier] = store
            .read_keys([&identity_key, &cool_key, &self.key(&id)])
            .await
            .map_err(Failure::Store)?;
        let identity = identity.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let current = Identity::parse(ask.agent, &identity, limits).ok_or(Error::Record)?;
        let holder = current.key().ok_or(Error::Grant(grant::Error::Holder))?;
        let holder = CoseKey {
            kid: None,
            alg: None,
            public: PublicKey::MlDsa65EcdsaP256(holder),
        };
        let holder = TrustedKey::new(Algorithm::MlDsa65EcdsaP256, &holder).map_err(|_| Error::Record)?;
        credential::check_proof(
            &holder,
            &ask_statement(authority, ask.agent, &ask.draft, ask.reason),
            &authority.to_string(),
            ask.proof,
            ask.nonce,
            limits,
            &mut SignatureBudget::new(&limits),
        )
        .map_err(|error| Error::Grant(grant::Error::Credential(error)))?;
        current.end.is_none().ok_or(Error::Grant(grant::Error::Child))?;
        let cooling = cooled(cool_key, cooling.as_ref(), latest)?;
        let anchor_key = self.grants.agents.anchor_key(&current.owner);
        let anchor = store.read(&anchor_key).await.map_err(Failure::Store)?;
        // The one stop of the owner ended the anchor record that the identity binds.
        current
            .anchored(anchor.as_ref())
            .ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let anchor = anchor.ok_or(Error::Grant(grant::Error::NotEnrolled))?;
        let earlier = earlier.and_then(|record| Asked::parse(&record.data, limits));
        let (slot, owner_slot, expires) = match earlier {
            // A second send after a lost response builds the same request, and its commit gives the first outcome.
            Some(earlier) if earlier.agent == *ask.agent => (earlier.slot, earlier.owner_slot, earlier.expires),
            _ => {
                let (slot, owner_slot) = self.free(store, ask.agent, &current.owner, random).await?;
                let expires = now.estimate().saturating_add(ASK_LIFETIME).min(deadline);
                (slot, owner_slot, Duration::from_secs(expires.as_secs()))
            }
        };
        let asked = Asked {
            id,
            agent: ask.agent.clone(),
            name: current.name,
            owner: current.owner,
            audiences: ask.draft.audiences.to_vec(),
            permissions: ask.draft.permissions.to_vec(),
            deadline,
            allowance: None,
            reason: ask.reason.into(),
            expires,
            slot,
            owner_slot,
        };
        let audit = Audit::of(Principal::Agent(asked.agent.clone()), ASK_ACTION, now);
        // An agent with no grant proves its key, as for a credential, and the audit names its owner.
        let mut proposal = Proposal::start(operation, audit, &Value::Bytes(id.as_bytes()), limits)?;
        proposal.attribute(asked.owner.clone());
        [
            Dependency::Version(identity_key, identity.version),
            Dependency::Version(anchor_key, anchor.version),
            cooling,
        ]
        .into_iter()
        .try_for_each(|read| proposal.read(read))?;
        let event = (Type::GrantRequested, "request", &id);
        self.place(&mut proposal, event, asked.holder(), asked.record())?;
        Ok((proposal, Plan::default(), asked))
    }

    /// The pending grant request `id` at `now`, for the review of its owner.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Two keyed reads.
    ///
    /// # Errors
    ///
    /// [`Error::Instance`] if the store holds no pending grant request `id`, also after its approval.
    /// [`Error::Denied`] if its owner denied it, [`Error::Expired`] at or after its end, [`Error::Record`] for a record
    /// with no valid form, [`Error::Time`] for a reading with no bound, and [`Failure::Store`] if a read fails.
    pub async fn asked<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        now: Reading,
    ) -> Result<Asked, Failure<S::Error>> {
        Ok(self.held_ask(store, id, now).await?.0)
    }

    /// Proposes the approval of the grant request `id` by its owner, the account of `fresh`, as the grant `draft`, or
    /// as the request with no `draft`. `draft` names no audience and no permission that the request does not name, and
    /// no later deadline. The grant keeps the allowance that the agent has now, unless `draft` has one: its children end, as after
    /// each change of a grant, and the agent can enroll them again. The proposal of
    /// [`Grants::issue`](grant::Grants::issue) issues the grant, so it keeps only what the owner holds now. It also reads the request and its slots at their versions, ends the slots, and writes
    /// the approval at the key of the request until its end. So an approval and a denial of one request commit at
    /// most once together. Show the [`Grant`] after the accepted commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Two keyed reads, and the reads of
    /// [`Grants::issue`](grant::Grants::issue).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::asked`]. [`Error::Owner`] if the owner of the request is not the account of `fresh`.
    /// [`Error::Wider`] for a `draft` that names more than the request. [`Error::Grant`] for each refusal of
    /// [`Grants::issue`](grant::Grants::issue). [`Error::Transition`] for the proposal.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the verification, the request, the grant, the policy, the time, the random source, and the counter are each one input of one approval"
    )]
    pub async fn grant_asked<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        id: &InstanceId,
        draft: Option<&Draft<'_>>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Grant), Failure<S::Error>> {
        let (asked, version, held) = self.held_ask(store, id, now).await?;
        (asked.owner == *fresh.account()).ok_or(Error::Owner)?;
        let asks = asked.draft();
        let mut draft = *draft.unwrap_or(&asks);
        grant::within(&draft, &asks).ok_or(Error::Wider)?;
        draft.allowance = draft.allowance.or(asked.allowance);
        let issue = self
            .grants
            .issue(store, fresh, &asked.agent, &draft, policy, now, random, driver);
        let (mut proposal, plan, grant) = issue.await?;
        // A change of the allowance between the two reads refuses here.
        proposal.read(held)?;
        let granted = cbor::form([Value::Text(GRANTED_FORM), Value::Bytes(id.as_bytes())]);
        let next = self.version(2, &granted);
        proposal.write(self.key(id), Some(&version), next, Some(asked.expires), granted)?;
        for (slot, version, _) in self.slots(id, asked.holder()) {
            proposal.end(slot, version)?;
        }
        proposal.until(asked.expires);
        Ok((proposal, plan, grant))
    }

    /// The status of the grant request `id` at `now`, for the agent that waits: [`Status::Pending`], or
    /// [`Status::Approved`] after the approval of its owner. The identity of a request is a capability for its status,
    /// as for an approval instance ([`Self::status`]).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Instance`] if the store holds no grant request `id`: no commit wrote it, its end passed, or a restore
    /// ended it. [`Error::Denied`] if its owner denied it, and the other errors of [`Self::asked`].
    pub async fn ask_status<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        now: Reading,
    ) -> Result<Status, Failure<S::Error>> {
        let record = store.read(&self.key(id)).await.map_err(Failure::Store)?;
        let granted = record.as_ref().is_some_and(|record| {
            matches!(
                cbor::decode(&record.data, Limits::default()),
                Ok(Value::Array(items)) if matches!(items.as_slice(), [Value::Text(GRANTED_FORM), Value::Bytes(at)] if *at == id.as_bytes())
            )
        });
        if granted {
            return Ok(Status::Approved);
        }
        self.pending_ask(id, record.as_ref(), now)?;
        Ok(Status::Pending)
    }

    /// The pending grant request `id` at `now` with the allowance of the current grant of its agent, the version of its
    /// record, and the read of that grant.
    async fn held_ask<S: Store>(
        &self,
        store: &mut S,
        id: &InstanceId,
        now: Reading,
    ) -> Result<(Asked, AuthorityVersion, Dependency), Failure<S::Error>> {
        let record = store.read(&self.key(id)).await.map_err(Failure::Store)?;
        let mut asked = self.pending_ask(id, record.as_ref(), now)?;
        let version = record.ok_or(Error::Instance)?.version;
        let key = grant::key(&self.grants.authority, &asked.owner, &asked.agent);
        let held = store.read(&key).await.map_err(Failure::Store)?;
        if let Some(held) = &held {
            let grant = Grant::parse(held, self.grants.limits).ok_or(Error::Record)?;
            asked.allowance = grant.allowance.filter(|_| now.estimate() < grant.deadline);
        }
        Ok((asked, version, Dependency::of(key, held.as_ref())))
    }

    /// The pending grant request `id` of `record` at `now`.
    fn pending_ask(&self, id: &InstanceId, record: Option<&Record>, now: Reading) -> Result<Asked, Error> {
        let latest = now.latest()?;
        let record = record.ok_or(Error::Instance)?;
        let Some(asked) = Asked::parse(&record.data, self.grants.limits) else {
            // A denial, an approval, or an approval instance.
            return Err(super::pending(record).err().unwrap_or(Error::Instance));
        };
        (asked.id == *id).ok_or(Error::Record)?;
        (latest < asked.expires).ok_or(Error::Expired)?;
        Ok(asked)
    }

    /// The operation identity of the request of `agent` with the nonce `nonce`: the SHA-256 digest of
    /// `["rsauthnz.approval.ask.1", authority, agent, nonce]`. Its first [`INSTANCE_BYTES`] bytes are the identity of
    /// the request.
    fn ask_operation(&self, agent: &Id<Agent>, nonce: &[u8; 32]) -> OperationId {
        OperationId::of([
            Value::Text(ASK_FORM),
            self.grants.authority.to_cbor(),
            agent.to_cbor(),
            Value::Bytes(nonce),
        ])
    }
}

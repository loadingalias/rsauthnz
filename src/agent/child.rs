//! Child agents: an enrolled agent with an [`Allowance`](crate::grant::Allowance) in its grant enrolls a child agent
//! with a narrower grant, and no prompt of the owner ([`Agents::child`]). The child has its own key, identity, and
//! audit. Its owner comes from the identity of its parent, never from a request. Its grant binds the revision of the
//! grant of each ancestor, so a revocation, a change, or a stop of an ancestor ends it. A child grant never changes:
//! the parent ends a child ([`Agents::end_child`]), or the owner revokes it, and the parent enrolls a new one.

use alloc::vec::Vec;
use core::time::Duration;

use super::{Agents, Anchor, CHILD, Error, Failure, Holder, Identity, KEY_BYTES, Route, encode, name_valid, read};
use crate::cbor::Value;
use crate::cose::{Key as CoseKey, PublicKey, TrustedKey};
use crate::credential;
use crate::crypto::{self, Algorithm};
use crate::grant::{self, Allowance, Decided, Draft, Grant, permissions_form};
use crate::id::{Agent, Authority, Id, Principal};
use crate::limits::SignatureBudget;
use crate::store::driver::{Driver, Plan};
use crate::store::{self, Record, Store};
use crate::time::Reading;
use crate::transition::{Change, Dependency, OperationId, Proposal};

/// The first item of the statement of the enrollment of a child, and the domain of its operation identity.
const CHILD_FORM: &str = "rsauthnz.agent.child.1";

/// The first item of the statement of the end of a child, and the domain of its operation identity.
const END_FORM: &str = "rsauthnz.agent.child.end.1";

/// The action of the audit record of the end of a child.
const END: &str = "agent.child.end";

/// The bytes that the proof of the enrollment of a child binds ([`Child::proof`]): the canonical CBOR form
/// `["rsauthnz.agent.child.1", authority, parent, key, name, audiences, permissions, deadline, allowance]`, with each
/// permission and the allowance in the form of a grant record, or null for no allowance, and the deadline in whole
/// seconds.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn child_statement(
    authority: &Id<Authority>,
    parent: &Id<Agent>,
    key: &[u8; KEY_BYTES],
    name: &str,
    draft: &Draft<'_>,
) -> Vec<u8> {
    encode(&[
        Value::Text(CHILD_FORM),
        authority.to_cbor(),
        parent.to_cbor(),
        Value::Bytes(key),
        Value::Text(name),
        Value::Array(draft.audiences.iter().map(Id::to_cbor).collect()),
        permissions_form(draft.permissions),
        Value::Unsigned(draft.deadline.as_secs()),
        draft.allowance.map_or(Value::Null, Allowance::form),
    ])
}

/// The bytes that the proof of the end of a child binds ([`ChildEnd::proof`]): the canonical CBOR form
/// `["rsauthnz.agent.child.end.1", authority, parent, child]`.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn end_statement(authority: &Id<Authority>, parent: &Id<Agent>, child: &Id<Agent>) -> Vec<u8> {
    encode(&[
        Value::Text(END_FORM),
        authority.to_cbor(),
        parent.to_cbor(),
        child.to_cbor(),
    ])
}

/// The enrollment of a child by its parent ([`Agents::child`]).
#[derive(Clone, Copy, Debug)]
pub struct Child<'a> {
    /// The parent, an enrolled agent whose grant has an allowance.
    pub parent: &'a Id<Agent>,
    /// The composite ML-DSA-65 + ECDSA P-256 public key that the child made in its custody.
    pub key: &'a [u8; KEY_BYTES],
    /// The name of the child, which passes the [text check](crate::text::check).
    pub name: &'a str,
    /// The grant of the child, within the grant of the parent and its allowance.
    pub draft: Draft<'a>,
    /// 32 random bytes of the parent. After a lost response, send the same enrollment with the same nonce: it is the
    /// same operation, and it gives the same child.
    pub nonce: &'a [u8; 32],
    /// The proof of possession of the current key of the parent ([`credential::ProofDraft`]) over the bytes of
    /// [`child_statement`], for the audience of the authority in its text form, with the nonce as its challenge.
    pub proof: &'a [u8],
}

/// The end of a child by its parent ([`Agents::end_child`]).
#[derive(Clone, Copy, Debug)]
pub struct ChildEnd<'a> {
    /// The parent.
    pub parent: &'a Id<Agent>,
    /// The child.
    pub child: &'a Id<Agent>,
    /// 32 random bytes of the parent, as for [`Child::nonce`].
    pub nonce: &'a [u8; 32],
    /// The proof of possession of the current key of the parent over the bytes of [`end_statement`], as for
    /// [`Child::proof`].
    pub proof: &'a [u8],
}

impl Agents {
    /// Proposes the enrollment of the child of `child` by its parent at `now`. In order: the name passes its check and
    /// the draft its bounds. The proof is of the current key of the parent. The identity of the parent binds the
    /// current anchor of its owner, and its grant, before its deadline, has an allowance that admits the draft
    /// ([`Grant::chain`], [`Allowance`]): each audience and each permission of the grant of the parent, a deadline no
    /// later, each mark at least as strict as the mark of the parent and of the allowance, each budget in the unit of
    /// the budget of the parent, and an allowance with fewer levels. The grant of each ancestor of the parent has the
    /// revision that the grant of the parent binds. A slot of the children of the parent is free: no child of its
    /// current revision holds it.
    ///
    /// One commit writes the identity of the child with its key, owned by the owner of the parent, its entry under the
    /// owner, its grant under the policy version of the grant of the parent with the chain of the parent and the
    /// parent last, and its slot. It reads the identity and the grant of the parent and of each ancestor at their
    /// versions, the anchor, and the policy version, so an end or a change of each before it refuses it. The operation
    /// identity is a digest of the parent and the nonce, and the identifier of the child comes from it. Its audit names
    /// the parent as the actor, and the owner.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check of the proof, three reads: the
    /// identity of the parent, then its grant and the anchor, then the grant of each ancestor and the slots with
    /// their dead versions, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name that fails its check, and [`Error::Grant`] with [`grant::Error::Draft`],
    /// [`grant::Error::Deadline`], [`grant::Error::Budget`], or [`grant::Error::Limit`] for a draft out of its bounds.
    /// [`Error::NotEnrolled`] if the parent has no identity, or its owner stopped its agents. [`Error::Credential`] if
    /// the proof refuses. [`Error::Grant`] with [`grant::Error::NoGrant`] if the parent or an ancestor has no grant,
    /// [`grant::Error::Revision`] if a change replaced the grant of an ancestor, and [`grant::Error::Expired`] after the
    /// deadline of the grant of the parent. [`Error::Wider`] if the parent has no allowance, or the draft names more
    /// than it admits. [`Error::Children`] if the parent holds the most live children of its allowance.
    /// [`Error::Grant`] with [`grant::Error::Floor`] for a new budget at the replay floor. [`Error::Record`] for a
    /// record with no valid form, [`Error::Time`] for a reading with no bound, [`Error::Driver`] if the driver does not
    /// serve, [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    pub async fn child<S: Store>(
        &self,
        store: &mut S,
        child: &Child<'_>,
        now: Reading,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Identity, Grant), Failure<S::Error>> {
        name_valid(child.name)?;
        let grants = self.grants();
        let deadline = grants.deadline(&child.draft, now).map_err(Error::Grant)?;
        let latest = now.latest().map_err(Error::Time)?;
        let statement = child_statement(&self.authority, child.parent, child.key, child.name, &child.draft);
        let (parent, identity) = self
            .parent(store, child.parent, &statement, child.nonce, child.proof)
            .await?;
        let owner = parent.owner.clone();
        let grant_key = grant::key(&self.authority, &owner, child.parent);
        let anchor_key = self.anchor_key(&owner);
        let [grant, anchor] = store
            .read_keys([&grant_key, &anchor_key])
            .await
            .map_err(Failure::Store)?;
        // The one stop of the owner ended the anchor record that the identity binds.
        parent.anchored(anchor.as_ref()).ok_or(Error::NotEnrolled)?;
        let anchor = anchor.ok_or(Error::NotEnrolled)?;
        let grant = grant.ok_or(Error::Grant(grant::Error::NoGrant))?;
        let parsed = Grant::parse(&grant, self.limits)
            .filter(|parsed| parsed.agent == *child.parent && parsed.owner == owner)
            .ok_or(Error::Record)?;
        (latest < parsed.deadline).ok_or(Error::Grant(grant::Error::Expired))?;
        parsed.admits(&child.draft).ok_or(Error::Wider)?;
        let children = parsed.allowance.map_or(0, |allowance| allowance.children);
        let ancestors = parsed
            .chain
            .iter()
            .map(|link| grant::key(&self.authority, &owner, &link.agent));
        let slots = (0..children).map(|slot| grant::slot_key(&self.authority, &owner, child.parent, slot));
        let slots: Vec<_> = slots.collect();
        let keys: Vec<_> = ancestors
            .chain(slots.iter().flat_map(|slot| [slot.clone(), store::ended_key(slot)]))
            .collect();
        let records = store::read_many(store, &keys.iter().collect::<Vec<_>>())
            .await
            .map_err(Failure::Store)?;
        let (chain, slot_records) = records.split_at(parsed.chain.len());
        let operation = operation(CHILD_FORM, &self.authority, child.parent, child.nonce);
        let agent = self.agent_id(operation.as_bytes().first_chunk().expect("a digest has 16 bytes"));
        let mut proposal = self.proposal(
            operation,
            Principal::Agent(child.parent.clone()),
            CHILD,
            Value::Array(alloc::vec![child.parent.to_cbor(), agent.to_cbor()]),
            now,
        )?;
        proposal.attribute(owner.clone());
        let parent_reads = [
            Dependency::Version(self.agent_key(child.parent), identity.version),
            Dependency::Version(grant_key, grant.version),
        ];
        for read in parent_reads {
            proposal.read(read).map_err(Error::Transition)?;
        }
        for ((link, record), key) in parsed.chain.iter().zip(chain).zip(&keys) {
            let record = record.as_ref().ok_or(Error::Grant(grant::Error::NoGrant))?;
            let ancestor = Grant::parse(record, self.limits).ok_or(Error::Record)?;
            (ancestor.agent == link.agent && ancestor.revision == link.revision)
                .ok_or(Error::Grant(grant::Error::Revision))?;
            proposal
                .read(Dependency::Version(key.clone(), record.version.clone()))
                .map_err(Error::Transition)?;
        }
        // A slot is free with no record, or with a record of a child of an earlier revision, which its change ended.
        let free = slot_records.chunks(2).position(|pair| {
            pair[0].as_ref().is_none_or(|record| {
                grant::slot_parse(&record.data).is_none_or(|(revision, _)| revision != parsed.revision)
            })
        });
        let slot = free.ok_or(Error::Children)?;
        let (held, dead) = (&slot_records[2 * slot], &slot_records[2 * slot + 1]);
        // The grant revision is the version of the slot, so it is later than each version that the slot had.
        for record in [held, dead].into_iter().flatten() {
            driver.observe(&record.version);
        }
        let slot = u8::try_from(slot).expect("a slot is below CHILDREN_MAX");
        let enrolled = Identity {
            agent: agent.clone(),
            owner: owner.clone(),
            holder: Holder::Key((*child.key).into()),
            name: child.name.into(),
            workload: None,
            created: Duration::from_secs(now.estimate().as_secs()),
            generation: 1,
            version: self.version(1, &crypto::sha256(child.key)),
            anchor: anchor.version.clone(),
        };
        self.bind(&mut proposal, &enrolled, Route::Child, &Anchor::Current(anchor.version))
            .map_err(Error::Transition)?;
        let decided = Decided::child(&child.draft, deadline, &parsed, slot);
        let granted = self
            .first(store, &owner, &agent, &decided, now, driver, &mut proposal)
            .await?;
        let key = &slots[usize::from(slot)];
        let held = match held {
            Some(record) => Dependency::Version(key.clone(), record.version.clone()),
            None => Dependency::Absent(key.clone()),
        };
        proposal.read(held).map_err(Error::Transition)?;
        let write = Change::Write {
            key: key.clone(),
            version: granted.version.clone(),
            end: Some(granted.deadline),
            data: grant::slot_record(parsed.revision, &agent),
        };
        proposal.change(write).map_err(Error::Transition)?;
        Ok((proposal, Plan::default(), enrolled, granted))
    }

    /// Proposes the end of the child of `end` by its parent at `now`: the proof is of the current key of the parent, and
    /// the grant of the child names the parent last. One commit ends the identity of the child, its grant and its slot,
    /// and its entry, as a revocation by the owner does ([`Agents::revoke`]). Each child of the child ends with it,
    /// because each check of a child reads the grant of each ancestor. Its audit names the parent as the actor, and the
    /// owner.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One signature check of the proof, the reads of the
    /// identities of both agents and of the grant and the entry of the child, and the commit.
    ///
    /// # Errors
    ///
    /// [`Error::NotEnrolled`] if either agent has no identity, or the child has no grant that names the parent last.
    /// [`Error::Credential`] if the proof refuses, [`Error::Record`] for a record with no valid form,
    /// [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    pub async fn end_child<S: Store>(
        &self,
        store: &mut S,
        end: &ChildEnd<'_>,
        now: Reading,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let statement = end_statement(&self.authority, end.parent, end.child);
        let (parent, _) = self.parent(store, end.parent, &statement, end.nonce, end.proof).await?;
        let key = self.agent_key(end.child);
        let grant_key = grant::key(&self.authority, &parent.owner, end.child);
        let [record, grant] = store.read_keys([&key, &grant_key]).await.map_err(Failure::Store)?;
        let record = record.ok_or(Error::NotEnrolled)?;
        let identity = Identity::parse(end.child, &record, self.limits).ok_or(Error::Record)?;
        let grant = grant.and_then(|grant| Grant::parse(&grant, self.limits));
        let parented = grant.is_some_and(|grant| grant.chain.last().is_some_and(|link| link.agent == *end.parent));
        (identity.owner == parent.owner && parented).ok_or(Error::NotEnrolled)?;
        let operation = operation(END_FORM, &self.authority, end.parent, end.nonce);
        let actor = Principal::Agent(end.parent.clone());
        let request = Value::Array(alloc::vec![end.parent.to_cbor(), end.child.to_cbor()]);
        let mut proposal = self.proposal(operation, actor, END, request, now)?;
        proposal.attribute(parent.owner.clone());
        self.end(store, &identity, record, &mut proposal).await?;
        Ok((proposal, Plan::default()))
    }

    /// The current identity of the parent `parent` and its record, after the check of its proof `proof` of
    /// `statement` with the challenge `nonce`.
    async fn parent<S: Store>(
        &self,
        store: &mut S,
        parent: &Id<Agent>,
        statement: &[u8],
        nonce: &[u8; 32],
        proof: &[u8],
    ) -> Result<(Identity, Record), Failure<S::Error>> {
        let record = read(store, &self.agent_key(parent)).await?.ok_or(Error::NotEnrolled)?;
        let identity = Identity::parse(parent, &record, self.limits).ok_or(Error::Record)?;
        let key = identity.key().ok_or(Error::NotEnrolled)?;
        let key = CoseKey {
            kid: None,
            alg: None,
            public: PublicKey::MlDsa65EcdsaP256(key),
        };
        let key = TrustedKey::new(Algorithm::MlDsa65EcdsaP256, &key).map_err(|_| Error::Record)?;
        let audience = self.authority.to_string();
        let budget = &mut SignatureBudget::new(&self.limits);
        credential::check_proof(&key, statement, &audience, proof, nonce, self.limits, budget)
            .map_err(Error::Credential)?;
        Ok((identity, record))
    }
}

/// The operation identity of the statement `form` of `parent` with `nonce`: the SHA-256 digest of `[form, authority,
/// parent, nonce]`. A second send after a lost response is the same operation.
fn operation(form: &str, authority: &Id<Authority>, parent: &Id<Agent>, nonce: &[u8; 32]) -> OperationId {
    let form = encode(&[
        Value::Text(form),
        authority.to_cbor(),
        parent.to_cbor(),
        Value::Bytes(nonce),
    ]);
    OperationId::new(&crypto::sha256(&form)).expect("a digest of 32 bytes is a valid operation identity")
}

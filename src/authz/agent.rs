//! The agent path: the check of one request of an agent under the grant of its owner, and the scope that the operation
//! enforces at each use.

use alloc::vec;
use core::time::Duration;

use super::step::{self, Decision, Reads};
use super::{Policy, Request};
use crate::agent::Identity;
use crate::approval::Consumption;
use crate::bridge;
use crate::cbor::Value;
use crate::cose::PublicKey;
use crate::credential::Subject;
use crate::crypto::{Algorithm, Authentication};
use crate::evidence::{Artifact, Evidence};
use crate::grant::budget::Charge;
use crate::grant::hold::{self, Held, Hold, Settlement};
use crate::grant::{self, Approval, Budget, Error, Failure, Grant, Grants, LastUse, Permission};
use crate::id::{Action, Agent, Audience, AuthorityVersion, Human, Id, Principal, Resource, Unit};
use crate::limits::Limits;
use crate::store::{Record, Store};
use crate::time::Reading;
use crate::transition::{self, Audit, Change, Dependency, Key, OperationId, Proposal};

/// Checks that the grant of the agent of `evidence` permits `action` on `resource` at the physical time `now`, and
/// gives the checked scope. The evidence is the proof of possession of a credential of the agent
/// ([`credential::Verified::possession`](crate::credential::Verified::possession)), which names the agent, its owner,
/// the revision of its grant, and the audience, or the evidence of a bearer token of a client agent of the bearer bridge
/// ([`bridge::bearer`]). Each holder has one proof: an enrolled agent proves its key with a credential of the
/// purpose [`grant::purpose`], and a client agent presents a bearer token of the purpose [`bridge::purpose`]. The check reads the identity of the agent and its grant from one store
/// state ([`Store::read_keys`]), with the records that the first step of the decision of `policy` names
/// ([`Policy::step`]). A later step reads its keys with each of these keys from one store state again. Then the credential must be of the authority of `grants`, and must name the owner of
/// the identity and the current revision of the grant. The key that proved the possession must be the current key of
/// the agent. The grant must name the audience of the credential and the action on the resource, and `policy` must
/// permit the owner the action on the resource now, under the policy version of the grant. Thus effective access is
/// the grant intersected with the current authority of the owner, and it never exceeds either one. The scope keeps each
/// record that the decision read, so each use and each commit of the scope refuses after a change of one.
///
/// The requirements of the permit of the owner do not apply: they are requirements on the evidence of the owner, and
/// the issue of the grant took a fresh user verification of the owner.
///
/// The check also reads the retired set of the authority in the same store call ([`crate::retire`]): a retired
/// algorithm of the proof or of the issuer key refuses, and the scope names the remaining guarantee of a composite
/// ([`Granted::authentication`]).
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). One read of four keys and of the keys of the first step of the
/// decision, one SHA-256 digest of the key of the agent, and one policy decision. Each later step of the decision is one
/// more read, at most [`STEPS_MAX`](super::STEPS_MAX) reads in all.
///
/// # Errors
///
/// [`Error::Principal`] if the evidence is not of an agent credential of the purpose [`grant::purpose`] or
/// [`bridge::purpose`], [`Error::Holder`] if the proof does not fit the holder of the agent, and
/// [`Error::Issuer`] for a credential of another authority. [`Error::NotEnrolled`] if the store holds no identity of the agent, [`Error::Owner`] if the
/// credential names another owner, and [`Error::Key`] if a rotation replaced the key. [`Error::NoGrant`] if the agent
/// has no grant, and [`Error::Revision`] if the credential names another revision. [`Error::Expired`] at or after the
/// end of the credential, its issuer key, or the grant. [`Error::Audience`] and [`Error::Permission`] for an audience or a permission that the grant
/// does not name, [`Error::Policy`] for a grant of another policy version, and [`Error::Authority`] if the owner does
/// not hold the permission now. [`Error::Undecided`] for a decision over the bounds of its steps. [`Error::Record`] for
/// a record with no valid form, [`Error::Time`] for a reading with no bound, and [`Failure::Store`] if a read fails.
pub async fn check_agent<S: Store>(
    grants: &Grants,
    store: &mut S,
    evidence: &Evidence,
    action: &Id<Action>,
    resource: &Id<Resource>,
    policy: &(impl Policy + ?Sized),
    now: Reading,
) -> Result<Granted, Failure<S::Error>> {
    let latest = now.latest().map_err(Error::Time)?;
    let artifact = evidence.artifact().ok_or(Error::Principal)?;
    let claims = artifact.claims();
    let Subject::Agent { agent, owner, .. } = &claims.subject else {
        return Err(Error::Principal.into());
    };
    (claims.purpose == grant::purpose() || claims.purpose == bridge::purpose()).ok_or(Error::Principal)?;
    (claims.issuer == grants.authority).ok_or(Error::Issuer)?;
    let identity_key = grants.agents.identity_key(agent);
    let grant_key = grant::key(&grants.authority, owner, agent);
    let retired_key = crate::retire::key(&grants.authority);
    let anchor_key = grants.agents.anchor_key(owner);
    let request = Request {
        principal: &Principal::Human(owner.clone()),
        action,
        resource,
    };
    let joined = [&identity_key, &grant_key, &retired_key, &anchor_key];
    let ([identity, record, retired, anchor], decision) = step::decide(store, policy, &request, joined).await?;
    let retired = crate::retire::read(retired.as_ref(), grants.limits).map_err(|_| Error::Record)?;
    let authentication = evidence.remaining(&retired, None).map_err(Error::Retired)?;
    retired
        .issuer_accepts(&artifact.issuer, None)
        .ok_or(Error::IssuerRetired)?;
    let identity = identity.ok_or(Error::NotEnrolled)?;
    let current = Identity::parse(agent, &identity, grants.limits).ok_or(Error::Record)?;
    (current.owner == *owner).ok_or(Error::Owner)?;
    // The one stop of the owner ended the anchor record that the identity binds.
    current.anchored(anchor.as_ref()).ok_or(Error::NotEnrolled)?;
    let anchor = anchor.ok_or(Error::NotEnrolled)?;
    match (current.key(), artifact.confirmation) {
        (Some(key), Some(confirmation)) if claims.purpose == grant::purpose() => {
            (PublicKey::MlDsa65EcdsaP256(key).thumbprint() == confirmation).ok_or(Error::Key)?;
        }
        (None, None) if claims.purpose == bridge::purpose() => {}
        _ => return Err(Error::Holder.into()),
    }
    let record = record.ok_or(Error::NoGrant)?;
    let grant = Grant::parse(&record, grants.limits)
        .filter(|grant| grant.agent == *agent && grant.owner == *owner)
        .ok_or(Error::Record)?;
    let (permission, deadline) = grant.permission(artifact, action, resource, &decision, now, latest)?;
    Ok(Granted {
        agent: agent.clone(),
        owner: owner.clone(),
        revision: grant.revision,
        audience: claims.audience.clone(),
        action: action.clone(),
        resource: resource.clone(),
        approval: permission.approval,
        budget: permission.budget.clone(),
        charge: None,
        deadline,
        ends: grant.deadline,
        policy: grant.policy,
        identity: (identity_key, identity.version),
        anchor: (anchor_key, anchor.version),
        grant: (grant_key, record.version),
        retired: (retired_key.clone(), retired.dependency(retired_key)),
        reads: decision.reads,
        algorithms: (evidence.algorithm(), artifact.algorithm),
        issuer: artifact.issuer,
        authentication,
        consumption: None,
        limits: grants.limits,
    })
}

impl Grant {
    /// The same intersection of credential, grant, and current owner authority serves online and offline reads.
    pub(crate) fn permission(
        &self,
        artifact: &Artifact,
        action: &Id<Action>,
        resource: &Id<Resource>,
        decision: &Decision<'_>,
        now: Reading,
        latest: Duration,
    ) -> Result<(&Permission, Duration), Error> {
        let claims = artifact.claims();
        let Subject::Agent { agent, owner, revision } = &claims.subject else {
            return Err(Error::Principal);
        };
        (self.agent == *agent && self.owner == *owner).ok_or(Error::Owner)?;
        (self.revision == *revision).ok_or(Error::Revision)?;
        crate::cose::validity(claims.not_before, artifact.end(), now).map_err(|error| match error {
            crate::cose::Error::Expired => Error::Expired,
            other => Error::Credential(other.into()),
        })?;
        (latest < self.deadline.min(artifact.end())).ok_or(Error::Expired)?;
        self.audiences.contains(&claims.audience).ok_or(Error::Audience)?;
        let permission = self
            .permissions
            .iter()
            .find(|p| p.resource == *resource && p.action == *action)
            .ok_or(Error::Permission)?;
        (*decision.version == self.policy).ok_or(Error::Policy)?;
        let request = Request {
            principal: &Principal::Human(owner.clone()),
            action,
            resource,
        };
        let expires = decision.expires(&request, latest).ok_or(Error::Authority)?;
        Ok((permission, self.deadline.min(expires).min(artifact.end())))
    }
}

/// The scope of one request of an agent, which [`check_agent`] gave: the agent, its human owner, the grant revision,
/// the action on the resource, and the deadline. The operation enforces it at each use ([`Self::enforce`]), and an
/// operation that commits takes its proposal from it ([`Self::propose`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Granted {
    agent: Id<Agent>,
    owner: Id<Human>,
    revision: u64,
    /// The audience of the credential of the request.
    audience: Id<Audience>,
    action: Id<Action>,
    resource: Id<Resource>,
    approval: Approval,
    /// The budget of the permission.
    budget: Option<Budget>,
    /// The charge of the cost of the operation to the budget ([`Self::charge`]).
    charge: Option<Charge>,
    deadline: Duration,
    /// The grant deadline.
    ends: Duration,
    /// The policy version of the grant.
    policy: AuthorityVersion,
    /// The key and the version of the identity record of the agent that the check read.
    identity: (Key, AuthorityVersion),
    /// The key and the version of the anchor record of the agents of the owner that the check read
    /// ([`Agents::stop`](crate::agent::Agents::stop)).
    anchor: (Key, AuthorityVersion),
    /// The key and the version of the grant record that the check read.
    grant: (Key, AuthorityVersion),
    /// The key of the retired set of the authority, and its read.
    retired: (Key, Dependency),
    /// Each record that the decision of the policy read.
    reads: Reads,
    /// The algorithm of the proof of the request, and of the issuer key of its credential.
    algorithms: (Option<Algorithm>, Algorithm),
    /// The COSE Key Thumbprint of the issuer key of its credential.
    issuer: [u8; 32],
    /// The authentication of the proof that the retired set leaves.
    authentication: Option<Authentication>,
    /// The consumption of the approval of the operation, for a permission with the approval mark
    /// ([`Approvals::consume`](crate::approval::Approvals::consume)).
    pub(crate) consumption: Option<Consumption>,
    limits: Limits,
}

impl Granted {
    /// Checks that the operation does the action on the resource of the scope, that `policy` is at the version of the
    /// grant, that `now` is before the deadline, and that the identity of the agent, its grant, and each record that the
    /// decision of the policy read are still the records that the check read. Call it at each use, for example before
    /// each chunk of a streamed response: a revocation, a change of the grant, a rotation of the key, a retirement of its
    /// algorithm, or a change of a record of the decision then stops the work at its next use. The scope keeps no copy of
    /// the state, so each call reads it from one store state ([`Store::read_keys`]).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of four keys and of the keys of the decision.
    ///
    /// # Errors
    ///
    /// [`Error::Permission`] for another action or resource, [`Error::Policy`] for another policy version,
    /// [`Error::Expired`] if `now` permits a time at or after the deadline, and [`Error::Time`] if `now` has no known
    /// bound. [`Error::NotEnrolled`] if the identity ended or its owner stopped its agents, [`Error::Key`] if a rotation
    /// changed it,
    /// [`Error::NoGrant`] if the grant ended, and [`Error::Revision`] if a change replaced it. [`Error::Retired`] if
    /// the authority retired an algorithm of the request, and [`Error::Policy`] if a record of the decision changed:
    /// check again. [`Failure::Store`] if the read fails.
    pub async fn enforce<S: Store>(
        &self,
        store: &mut S,
        action: &Id<Action>,
        resource: &Id<Resource>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
    ) -> Result<(), Failure<S::Error>> {
        (*action == self.action && *resource == self.resource).ok_or(Error::Permission)?;
        (*policy.version() == self.policy).ok_or(Error::Policy)?;
        (now.latest().map_err(Error::Time)? < self.deadline).ok_or(Error::Expired)?;
        let joined = [&self.identity.0, &self.grant.0, &self.retired.0, &self.anchor.0];
        let ([identity, grant, retired, anchor], held) =
            step::reread(store, joined, &self.reads).await.map_err(Failure::Store)?;
        let same = |record: Option<Record>, (_, read): &(Key, AuthorityVersion), ended, changed| {
            (record.ok_or(ended)?.version == *read).ok_or(changed)
        };
        same(identity, &self.identity, Error::NotEnrolled, Error::Key)?;
        same(anchor, &self.anchor, Error::NotEnrolled, Error::NotEnrolled)?;
        same(grant, &self.grant, Error::NoGrant, Error::Revision)?;
        let retired = crate::retire::read(retired.as_ref(), self.limits).map_err(|_| Error::Record)?;
        let (proof, issuer) = self.algorithms;
        retired.check(issuer, None).map_err(Error::Retired)?;
        retired.issuer_accepts(&self.issuer, None).ok_or(Error::IssuerRetired)?;
        if let Some(proof) = proof {
            retired.check(proof, None).map_err(Error::Retired)?;
        }
        Ok(held.ok_or(Error::Policy)?)
    }

    /// The authentication of the proof of the request that the retired set of the authority leaves at the check: the
    /// full authentication of its algorithm, or the remaining guarantee of a composite with a retired component, such
    /// as [`Authentication::PostQuantum`]. `None` for a request whose proof has no signature of the agent.
    #[must_use]
    pub const fn authentication(&self) -> Option<Authentication> {
        self.authentication
    }

    /// States the cost of the operation that executes, `cost` in the smallest step of `unit`, for a permission with a
    /// budget ([`grant::Budget`]). The route states the cost from the operation that it executes, never from a claim of
    /// the agent. The check reads the record of the window that holds the earliest time of `now`, and the replay floor,
    /// from one store state. It refuses a cost over the rest of the window at once, before any effect. The scope then
    /// holds the charge, and its proposal ([`Self::propose`]) reads both records at their versions, writes the new sum,
    /// and ends at the end of the window. So in each window, the committed charges never pass the limit, also with
    /// concurrent operations: of two operations that each need the last unit, one commits and one conflicts. A cost of
    /// zero charges nothing. A permission with no budget charges nothing, and the call reads nothing.
    ///
    /// Charge before an effect outside the store: commit the proposal with its audit first, then run the effect. A
    /// failed effect keeps its charge. A lost reply of the commit is an unknown outcome: look it up with the operation
    /// identity, and never charge again.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of two keys.
    ///
    /// # Errors
    ///
    /// [`Error::Unit`] if `unit` is not the unit of the budget, and [`Error::Spent`] if the cost is over the rest of
    /// the window. [`Error::Restored`] if the window started at or before the replay floor of the store: each charge of
    /// it refuses until it ends. [`Error::Record`] for a record with no valid form, [`Error::Time`] if `now` has no
    /// bound, and [`Failure::Store`] if the read fails.
    pub async fn charge<S: Store>(
        &mut self,
        store: &mut S,
        unit: &Id<Unit>,
        cost: u64,
        now: Reading,
    ) -> Result<(), Failure<S::Error>> {
        let Some(budget) = &self.budget else {
            return Ok(());
        };
        let earliest = now.earliest().map_err(Error::Time)?;
        let permission = (&self.resource, &self.action);
        let grant = (&self.grant.0, &self.grant.1, self.ends);
        let charge = Charge::new(store, budget, permission, grant, unit, cost, earliest, self.limits).await?;
        self.charge = Some(charge);
        Ok(())
    }

    /// The proposal of an operation of the agent that commits, with the operation identity `operation` and the request
    /// `request` of the application. The audit names the agent as the actor, its owner as a separate field, and the
    /// action of the scope. The commit reads the identity, the grant, and the policy version of the check, so a
    /// revocation, a change, or a relevant policy change before the commit refuses it, and it refuses at or after the
    /// deadline. Add the changes of the operation to the proposal. Its request is `[resource, request]`.
    /// The commit also reads each record of the decision of the policy, so a change of one before the commit refuses it.
    ///
    /// A permission with a budget needs the charge of the cost of the operation in the scope ([`Self::charge`]). The
    /// proposal then charges the window, and the audit keeps the cost.
    ///
    /// A permission with the approval mark, or with a threshold that the cost passes, needs the consumption of a
    /// one-use approval of the owner in the scope ([`Approvals::consume`](crate::approval::Approvals::consume)). The
    /// proposal then reads the approval at its version and ends it, so the approval and the operation commit together
    /// or not at all, and it ends at the end of the approval.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`transition::Error::Cost`] for a permission with a budget and no charge in the scope.
    /// [`transition::Error::Approval`] for an operation that needs an approval and no consumption in the scope.
    /// [`transition::Error::Request`] if the request has no CBOR encoding within the limits of the grants.
    pub fn propose(
        &self,
        operation: OperationId,
        request: Value<'_>,
        now: Reading,
    ) -> Result<Proposal, transition::Error> {
        (self.budget.is_none() || self.charge.is_some()).ok_or(transition::Error::Cost)?;
        (!self.needs_approval() || self.consumption.is_some()).ok_or(transition::Error::Approval)?;
        let mut proposal = self.proposal(operation, self.action.clone(), request, now)?;
        if let Some(consumption) = &self.consumption {
            consumption.apply(&mut proposal)?;
        }
        if let Some(charge) = &self.charge {
            charge.apply(&mut proposal)?;
        }
        Ok(proposal)
    }

    /// The proposal of the hold of the budget of an operation whose effect commits in a store of the application
    /// ([`grant::hold`]): the proposal of [`Self::propose`], with its checks and the charge of its window, and the write
    /// of the record of the hold. An open hold counts against the budget as a charge does. The application commits the
    /// effect in its own store only before the deadline of the hold, or it commits a refusal, and then it settles the
    /// hold ([`hold::settle`]). The commit of the proposal reads the absence of the record of the hold, so the
    /// operation identity holds once.
    ///
    /// The deadline is `deadline` after the earliest time of `now`, at most [`grant::DEADLINE_MAX`]: take the hold
    /// right before the commit of the application, and [`grant::DEADLINE_DEFAULT`] is enough for one transaction. It
    /// is never after the end of the window or of the scope, and it is in whole seconds. Each effect then commits in its
    /// window and before the grant deadline. The record of the hold ends with the window.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::HoldDeadline`] for a deadline over [`grant::DEADLINE_MAX`], or one that is not after the latest time of
    /// `now`. [`Error::Transition`] with [`transition::Error::Cost`] for a scope with no charge, as a permission with no
    /// budget has, and the errors of [`Self::propose`]. [`Error::Time`] if `now` has no bound.
    pub fn hold(
        &self,
        operation: OperationId,
        request: Value<'_>,
        deadline: Duration,
        now: Reading,
    ) -> Result<(Proposal, Hold), Error> {
        (deadline <= grant::DEADLINE_MAX).ok_or(Error::HoldDeadline)?;
        let charge = self.charge.as_ref().ok_or(Error::Transition(transition::Error::Cost))?;
        let asked = now.earliest().map_err(Error::Time)?.saturating_add(deadline);
        let deadline = Duration::from_secs(asked.min(charge.end).min(self.deadline).as_secs());
        (deadline > now.latest().map_err(Error::Time)?).ok_or(Error::HoldDeadline)?;
        let mut proposal = self
            .propose(operation.clone(), request, now)
            .map_err(Error::Transition)?;
        let hold = Hold {
            operation: operation.clone(),
            agent: self.agent.clone(),
            owner: self.owner.clone(),
            revision: self.revision,
            policy: self.policy.clone(),
            // Only the owner approves an operation of the agent.
            approver: self.consumption.as_ref().map(|_| self.owner.clone()),
            unit: charge.unit.clone(),
            amount: charge.cost,
            deadline,
            settlement: Settlement::Open,
        };
        let key = hold::key(&operation);
        proposal
            .read(Dependency::Absent(key.clone()))
            .map_err(Error::Transition)?;
        let write = Change::Write {
            key,
            version: hold::version(&self.grant.1, 1),
            end: Some(charge.end),
            data: Held::new(hold.clone(), charge.window.clone()).data(),
        };
        proposal.change(write).map_err(Error::Transition)?;
        Ok((proposal, hold))
    }

    /// Whether the operation needs a one-use approval of the owner: the permission has the approval mark, or the cost
    /// of the charge in the scope ([`Self::charge`]) is over the threshold of the permission.
    #[must_use]
    pub fn needs_approval(&self) -> bool {
        self.approval.needs(self.cost())
    }

    /// The cost of the charge in the scope ([`Self::charge`]), or `None`.
    #[must_use]
    pub fn cost(&self) -> Option<u64> {
        self.charge.as_ref().map(|charge| charge.cost)
    }

    /// The proposal of [`Self::propose`] whose audit names `action`, such as the approval request of the operation.
    pub(crate) fn proposal(
        &self,
        operation: OperationId,
        action: Id<Action>,
        request: Value<'_>,
        now: Reading,
    ) -> Result<Proposal, transition::Error> {
        let audit = Audit {
            actor: Principal::Agent(self.agent.clone()),
            action,
            time: now,
        };
        let request = Value::Array(vec![self.resource.to_cbor(), request]);
        let mut proposal = Proposal::start(operation, audit, &request, self.limits)?;
        proposal.attribute(self.owner.clone());
        let reads = [
            Dependency::Version(self.identity.0.clone(), self.identity.1.clone()),
            Dependency::Version(self.anchor.0.clone(), self.anchor.1.clone()),
            Dependency::Version(self.grant.0.clone(), self.grant.1.clone()),
            self.retired.1.clone(),
            Dependency::Policy(self.policy.clone()),
        ];
        for read in reads.into_iter().chain(step::dependencies(&self.reads)) {
            proposal.read(read)?;
        }
        proposal.until(self.deadline);
        Ok(proposal)
    }

    /// The agent.
    #[must_use]
    pub const fn agent(&self) -> &Id<Agent> {
        &self.agent
    }

    /// The human owner of the agent.
    #[must_use]
    pub const fn owner(&self) -> &Id<Human> {
        &self.owner
    }

    /// The revision of the grant.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// The audience of the credential of the request: the verifier that the request named.
    #[must_use]
    pub const fn audience(&self) -> &Id<Audience> {
        &self.audience
    }

    /// The action of the scope.
    #[must_use]
    pub const fn action(&self) -> &Id<Action> {
        &self.action
    }

    /// The resource of the scope.
    #[must_use]
    pub const fn resource(&self) -> &Id<Resource> {
        &self.resource
    }

    /// The end of the scope: the earliest of the grant deadline, the end of the permit of the owner, and the end of the
    /// credential of the agent. The scope is not valid at this time and after it.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Whether the operation also needs a one-use approval of the owner.
    #[must_use]
    pub const fn approval(&self) -> Approval {
        self.approval
    }

    /// The budget of the permission, or `None`. An operation of a permission with a budget states its cost
    /// ([`Self::charge`]).
    #[must_use]
    pub const fn budget(&self) -> Option<&Budget> {
        self.budget.as_ref()
    }

    /// The last use of the grant in the window that starts at `window` ([`grant::Usage::note`]).
    pub(crate) fn last_use(&self, window: Duration) -> LastUse {
        LastUse {
            agent: self.agent.clone(),
            owner: self.owner.clone(),
            revision: self.revision,
            grant: self.grant.clone(),
            ends: self.ends,
            window,
        }
    }
}

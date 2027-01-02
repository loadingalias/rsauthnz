//! The agent path: the check of one request of an agent under the grant of its owner, and the scope that the operation
//! enforces at each use.

use alloc::vec;
use alloc::vec::Vec;
use core::iter;
use core::time::Duration;

use super::step::{self, Decision, Reads};
use super::{Policy, Request};
use crate::agent::{Holder, Identity};
use crate::approval::{Consumption, Operation};
use crate::bridge;
use crate::cbor::Value;
use crate::credential::Subject;
use crate::crypto::{Algorithm, Authentication};
use crate::evidence::{Artifact, Evidence};
use crate::grant::budget::Charge;
use crate::grant::hold::{self, Held, Hold, Settlement};
use crate::grant::{self, Error, Failure, Grant, Grants, LastUse, Permission};
use crate::id::{Action, Agent, Audience, AuthorityVersion, Human, Id, Principal, Resource, Unit, permissions_to_cbor};
use crate::limits::{Limit, Limits};
use crate::store::driver::Stamp;
use crate::store::{self, Record, Store};
use crate::time::Reading;
use crate::transition::{self, Audit, Dependency, Key, OperationId, Proposal};

/// The most permissions of one check of an agent ([`check_agent`]).
pub const PERMISSIONS_MAX: usize = 8;

/// Checks that the grant of the agent of `evidence` permits each of `permissions`, an action on a resource, at the
/// physical time `now`, and gives the checked scope. One operation can need more than one permission, such as a push to a
/// repository and a move of its tag. The check refuses when one of them refuses. A permission that the list names twice
/// counts once.
///
/// The evidence is the proof of possession of a credential of the agent
/// ([`credential::Verified::possession`](crate::credential::Verified::possession)), which names the agent, its owner,
/// the revision of its grant, and the audience, or the evidence of a bearer token of a client agent of the bearer bridge
/// ([`bridge::bearer`]). Each holder has one proof: an enrolled agent, or a run of an approved workload, proves its key
/// with a credential of the purpose [`grant::purpose`], and a client agent presents a bearer token of the purpose
/// [`bridge::purpose`]. The evidence of a short secret ([`Grants::presented`]) has the credential of the signed request
/// that got the secret, so its check reads the same records. The secret must also name each permission, and the permit of
/// `policy` for each one must take a secret ([`Permit::secret`](super::Permit::secret)).
///
/// The check reads the identity of the agent and its grant from one store state ([`Store::read_keys`]), with the records
/// that the first step of each decision of `policy` names ([`Policy::step`]). A later step reads its keys with each of
/// these keys from one store state again. Then the credential must be of the
/// authority of `grants`, and must name the owner of the identity and the current revision of the grant. The key that
/// proved the possession must be the current key of the agent. For the agent of a workload, it is the key of the run that
/// got the credential. The grant must name the audience of the credential and each permission, and `policy`
/// must permit the owner each one now, under the policy version of the grant. Thus effective access is
/// the grant intersected with the current authority of the owner, and it never exceeds either one. The scope keeps each
/// record that a decision read, so each use and each commit of the scope refuses after a change of one.
///
/// The grant of a child names the grant of each ancestor ([`Grant::chain`]). The check of a child then reads each of
/// them from one store state, and each must have the revision that the grant of the child binds. So a revocation, a
/// change, or a stop of an ancestor ends each grant below it. The grant of the child names no more than the grant of
/// its parent, and a grant never widens without a new revision, so the revisions are enough.
///
/// The requirements of the permit of the owner do not apply: they are requirements on the evidence of the owner, and
/// the issue of the grant took a fresh user verification of the owner.
///
/// The check also reads the retired set of the authority in the same store call ([`crate::retire`]): a retired
/// algorithm of the proof or of the issuer key refuses, and the scope names the remaining guarantee of a composite
/// ([`Granted::authentication`]).
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). One read of four keys and of the keys of the first step of each
/// decision, one SHA-256 digest of the key of the agent, and one policy decision for each permission. Each later step of
/// the decisions is one more read, at most [`STEPS_MAX`](super::STEPS_MAX) reads in all. A child adds one read of at most
/// [`DEPTH_MAX`](grant::DEPTH_MAX) keys: the grant of each ancestor.
///
/// # Errors
///
/// [`Error::Limit`] with [`Limit::Permissions`] for no permission or more than [`PERMISSIONS_MAX`].
/// [`Error::Principal`] if the evidence is not of an agent credential of the purpose [`grant::purpose`] or
/// [`bridge::purpose`], [`Error::Holder`] if the proof does not fit the holder of the agent, and
/// [`Error::Issuer`] for a credential of another authority. [`Error::NotEnrolled`] if the store holds no identity of the
/// agent, [`Error::Owner`] if the credential names another owner, and [`Error::Key`] if a rotation replaced the key.
/// [`Error::NoGrant`] if the agent has no grant, and [`Error::Revision`] if the credential names another revision. For a
/// child, [`Error::NoGrant`] if an ancestor has no grant, and [`Error::Revision`] if a change replaced the grant of an
/// ancestor. [`Error::Expired`] at or after the end of the credential, its issuer key, or the grant. [`Error::Audience`]
/// and [`Error::Permission`] for an audience or a permission that the grant does not name, [`Error::Policy`] for a grant
/// of another policy version, and [`Error::Authority`] if the owner does not hold a permission now. [`Error::Unsigned`]
/// for a short secret that does not serve a permission. [`Error::Undecided`] for a decision over the bounds of its steps,
/// or decisions that need more records than one read takes. [`Error::Record`] for a record with no valid form,
/// [`Error::Time`] for a reading with no bound, and [`Failure::Store`] if a read fails.
pub async fn check_agent<S: Store>(
    grants: &Grants,
    store: &mut S,
    evidence: &Evidence,
    permissions: &[(&Id<Action>, &Id<Resource>)],
    policy: &(impl Policy + ?Sized),
    now: Reading,
) -> Result<Granted, Failure<S::Error>> {
    let counted = (1..=PERMISSIONS_MAX).contains(&permissions.len());
    counted.ok_or(Error::Limit(Limit::Permissions))?;
    let latest = now.latest()?;
    let artifact = evidence.artifact().ok_or(Error::Principal)?;
    let claims = artifact.claims();
    let Subject::Agent { agent, owner, .. } = &claims.subject else {
        return Err(Error::Principal.into());
    };
    (claims.purpose == grant::purpose() || claims.purpose == bridge::purpose()).ok_or(Error::Principal)?;
    (claims.issuer == grants.authority).ok_or(Error::Issuer)?;
    let identity_key = grants.agents.agent_key(agent);
    let grant_key = grant::key(&grants.authority, owner, agent);
    let retired_key = crate::retire::key(&grants.authority);
    let anchor_key = grants.agents.anchor_key(owner);
    let principal = Principal::Human(owner.clone());
    let mut requests = Vec::<Request<'_>>::with_capacity(permissions.len());
    for &(action, resource) in permissions {
        let same = |earlier: &Request<'_>| earlier.action == action && earlier.resource == resource;
        if !requests.iter().any(same) {
            requests.push(Request {
                principal: &principal,
                action,
                resource,
            });
        }
    }
    let joined = [&identity_key, &grant_key, &retired_key, &anchor_key];
    let ([identity, record, retired, anchor], decisions, reads) =
        step::decide_all(store, policy, &requests, joined).await?;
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
    match (&current.holder, artifact.confirmation) {
        (Holder::Key(thumbprint), Some(confirmation)) if claims.purpose == grant::purpose() => {
            (*thumbprint == confirmation).ok_or(Error::Key)?;
        }
        // The issue of the credential checked the key and the token of the run.
        (Holder::Workload, Some(_)) if claims.purpose == grant::purpose() => {}
        (Holder::Client(_), None) if claims.purpose == bridge::purpose() => {}
        _ => return Err(Error::Holder.into()),
    }
    let grant = Grant::parse(&record.ok_or(Error::NoGrant)?, grants.limits)
        .filter(|grant| grant.agent == *agent && grant.owner == *owner)
        .ok_or(Error::Record)?;
    let (mut permissions, mut deadline) = (Vec::with_capacity(requests.len()), Duration::MAX);
    for (request, decision) in requests.iter().zip(&decisions) {
        let (permission, end) = grant.permission(artifact, request, decision, now, latest)?;
        permissions.push(permission);
        deadline = deadline.min(end);
    }
    let chain = ancestors(grants, store, &grant).await?;
    Ok(Granted {
        grant: (grant_key, grant),
        chain,
        audience: claims.audience.clone(),
        permissions,
        charge: None,
        deadline,
        identity: (identity_key, identity.version),
        anchor: (anchor_key, anchor.version),
        retired: (retired_key.clone(), retired.dependency(retired_key)),
        reads,
        algorithms: (evidence.algorithm(), artifact.algorithm),
        issuer: artifact.issuer,
        authentication,
        secret: artifact.secret.as_ref().map(|secret| secret.record.clone()),
        consumption: None,
        limits: grants.limits,
    })
}

/// The grant of each ancestor of the child grant `grant` with its key, from one store state, each at the revision that
/// `grant` binds. A grant of the owner has no ancestor, and the call reads nothing.
pub(crate) async fn ancestors<S: Store>(
    grants: &Grants,
    store: &mut S,
    grant: &Grant,
) -> Result<Vec<(Key, Grant)>, Failure<S::Error>> {
    if grant.chain.is_empty() {
        return Ok(Vec::new());
    }
    let keys: Vec<Key> = grant
        .chain
        .iter()
        .map(|link| grant::key(&grants.authority, &grant.owner, &link.agent))
        .collect();
    let records = store::read_many(store, &keys.iter().collect::<Vec<_>>())
        .await
        .map_err(Failure::Store)?;
    let ancestors = grant.chain.iter().zip(keys).zip(records).map(|((link, key), record)| {
        let ancestor = Grant::parse(&record.ok_or(Error::NoGrant)?, grants.limits)
            .filter(|ancestor| ancestor.agent == link.agent)
            .ok_or(Error::Record)?;
        (ancestor.revision == link.revision).ok_or(Error::Revision)?;
        Ok((key, ancestor))
    });
    Ok(ancestors.collect::<Result<_, Error>>()?)
}

impl Grant {
    /// The same intersection of credential, grant, and current owner authority serves online and offline reads. It gives
    /// the permission of `request`, with the approval that the grant or the permit of `decision` demands, and its end.
    pub(crate) fn permission(
        &self,
        artifact: &Artifact,
        request: &Request<'_>,
        decision: &Decision<'_>,
        now: Reading,
        latest: Duration,
    ) -> Result<(Permission, Duration), Error> {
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
        let (action, resource) = (request.action, request.resource);
        let named = self
            .permissions
            .iter()
            .find(|permission| permission.names(action, resource));
        let named = named.ok_or(Error::Permission)?;
        (*decision.version == self.policy).ok_or(Error::Policy)?;
        let permit = decision.valid(request, latest).ok_or(Error::Authority)?;
        if let Some(secret) = &artifact.secret {
            let named = |(named, by): &(Id<Action>, Id<Resource>)| named == action && by == resource;
            (permit.secret && secret.permissions.iter().any(named)).ok_or(Error::Unsigned)?;
        }
        let end = self.deadline.min(permit.expires).min(artifact.end());
        let approval = named.approval.under(permit);
        Ok((
            Permission {
                approval,
                ..named.clone()
            },
            end,
        ))
    }
}

/// The scope of one request of an agent, which [`check_agent`] gave: the agent, its human owner, the grant revision,
/// each permission of the request, and the deadline. The operation enforces it at each use ([`Self::enforce`]), and an
/// operation that commits takes its proposal from it ([`Self::propose`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Granted {
    /// The grant that the check read, with its key.
    grant: (Key, Grant),
    /// The grant of each ancestor of a child with its key, from the grant of the owner to the parent.
    chain: Vec<(Key, Grant)>,
    /// The audience of the credential of the request.
    audience: Id<Audience>,
    /// The permissions of the request, at least one, each with the approval that the grant or the policy demands.
    permissions: Vec<Permission>,
    /// The charge of the cost of the operation to each budget of the permissions ([`Self::charge`]).
    charge: Option<Charge>,
    deadline: Duration,
    /// The key and the version of the identity record of the agent that the check read.
    identity: (Key, AuthorityVersion),
    /// The key and the version of the anchor record of the agents of the owner that the check read
    /// ([`Agents::stop`](crate::agent::Agents::stop)).
    anchor: (Key, AuthorityVersion),
    /// The key of the retired set of the authority, and its read.
    retired: (Key, Dependency),
    /// Each record that the decisions of the policy read.
    reads: Reads,
    /// The algorithm of the proof of the request, and of the issuer key of its credential.
    algorithms: (Option<Algorithm>, Algorithm),
    /// The COSE Key Thumbprint of the issuer key of its credential.
    issuer: [u8; 32],
    /// The authentication of the proof that the retired set leaves.
    authentication: Option<Authentication>,
    /// The record of the short secret that authenticated the request, which the audit record of its operation names.
    secret: Option<Key>,
    /// The consumption of the approval of the operation, for an operation that needs one
    /// ([`Approvals::consume`](crate::approval::Approvals::consume)).
    pub(crate) consumption: Option<Consumption>,
    limits: Limits,
}

impl Granted {
    /// The grant of the agent, then the grant of each ancestor of a child, each with its key.
    fn grants(&self) -> impl Iterator<Item = &(Key, Grant)> {
        iter::once(&self.grant).chain(&self.chain)
    }

    /// Checks that the operation does an action on a resource of the scope, that `policy` is at the version of the
    /// grant, that `now` is before the deadline, and that the identity of the agent, its grant, and each record that the
    /// decisions of the policy read are still the records that the check read. Call it at each use, for example before
    /// each chunk of a streamed response: a revocation, a change of the grant, a rotation of the key, a retirement of its
    /// algorithm, or a change of a record of a decision then stops the work at its next use. The scope keeps no copy of
    /// the state, so each call reads it from one store state ([`Store::read_keys`]).
    ///
    /// A use of an action that the owner limits needs the charge ([`Self::charge`]) and the approval
    /// ([`Approvals::consume`](crate::approval::Approvals::consume)) of its operation in the scope, as a commit does.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of four keys and of the keys of the decisions. A
    /// child adds one read of the grant of each ancestor.
    ///
    /// # Errors
    ///
    /// [`Error::Permission`] for an action on a resource that the scope does not name, [`Error::Limited`] for a limit of
    /// the owner that the scope does not serve, [`Error::Policy`] for another policy version, [`Error::Expired`] if `now`
    /// permits a time at or after the deadline, and [`Error::Time`] if `now` has no known bound. [`Error::NotEnrolled`] if
    /// the identity ended or its owner stopped its agents, [`Error::Key`] if a rotation changed it, [`Error::NoGrant`] if
    /// the grant ended, and [`Error::Revision`] if a change replaced it. [`Error::Retired`] if the authority retired an
    /// algorithm of the request, and [`Error::Policy`] if a record of a decision changed: check again.
    /// [`Failure::Store`] if the read fails.
    pub async fn enforce<S: Store>(
        &self,
        store: &mut S,
        action: &Id<Action>,
        resource: &Id<Resource>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
    ) -> Result<(), Failure<S::Error>> {
        let named = |permission: &Permission| permission.names(action, resource);
        self.permissions.iter().any(named).ok_or(Error::Permission)?;
        self.ready().map_err(|_| Error::Limited)?;
        (*policy.version() == self.grant.1.policy).ok_or(Error::Policy)?;
        (now.latest()? < self.deadline).ok_or(Error::Expired)?;
        let joined = [&self.identity.0, &self.grant.0, &self.retired.0, &self.anchor.0];
        let ([identity, grant, retired, anchor], held) =
            step::reread(store, joined, &self.reads).await.map_err(Failure::Store)?;
        let same = |record: Option<Record>, read: &AuthorityVersion, ended, changed| {
            (record.ok_or(ended)?.version == *read).ok_or(changed)
        };
        same(identity, &self.identity.1, Error::NotEnrolled, Error::Key)?;
        same(anchor, &self.anchor.1, Error::NotEnrolled, Error::NotEnrolled)?;
        same(grant, &self.grant.1.version, Error::NoGrant, Error::Revision)?;
        if !self.chain.is_empty() {
            let keys: Vec<&Key> = self.chain.iter().map(|(key, _)| key).collect();
            let records = store::read_many(store, &keys).await.map_err(Failure::Store)?;
            for (record, (_, ancestor)) in records.into_iter().zip(&self.chain) {
                same(record, &ancestor.version, Error::NoGrant, Error::Revision)?;
            }
        }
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
    /// as [`Authentication::PostQuantum`]. A bearer token gives the authentication of its issuer key, and a short secret
    /// gives `None`.
    #[must_use]
    pub const fn authentication(&self) -> Option<Authentication> {
        self.authentication
    }

    /// States the cost of the operation that executes, `cost` in the smallest step of `unit`. The route states the cost
    /// from the operation that it executes, never from a claim of the agent. The call charges it to the budget
    /// ([`grant::Budget`]) of each permission of the scope that has one. For a child, it also charges the budget that each
    /// ancestor has for the permission. All these budgets must have the unit `unit`. With no budget, the call reads
    /// nothing, and the audit of the operation still keeps the cost.
    ///
    /// The check reads the record of each window that holds the earliest time of `now`, and the replay floor. It refuses
    /// a cost over the rest of one window at once, before any effect. The scope then holds the charge, and its proposal
    /// ([`Self::propose`]) reads these records at their versions, writes each new sum, and ends at the end of the first
    /// window that ends. So in each window, the committed charges never pass the limit, also with concurrent operations:
    /// of two operations that each need the last unit, one commits and one conflicts. A cost of zero charges nothing.
    ///
    /// Charge before an effect outside the store: commit the proposal with its audit first, then run the effect. A
    /// failed effect keeps its charge. A lost reply of the commit is an unknown outcome: look it up with the operation
    /// identity, and never charge again.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One store call for each
    /// [`READ_KEYS_MAX`](crate::store::READ_KEYS_MAX) keys: the window of each budget, and the replay floor.
    ///
    /// # Errors
    ///
    /// [`Error::Unit`] if `unit` is not the unit of each budget, and [`Error::Spent`] if the cost is over the rest of
    /// a window. [`Error::Restored`] if a window started at or before the replay floor of the store: each charge of
    /// it refuses until it ends. [`Error::Record`] for a record with no valid form, [`Error::Time`] if `now` has no
    /// bound, and [`Failure::Store`] if a read fails.
    pub async fn charge<S: Store>(
        &mut self,
        store: &mut S,
        unit: &Id<Unit>,
        cost: u64,
        now: Reading,
    ) -> Result<(), Failure<S::Error>> {
        let budgets = self.grants().flat_map(|(key, grant)| {
            let budgets = grant.budgets(&self.permissions);
            budgets.map(move |(permission, budget)| (key, grant, permission, budget))
        });
        let budgets: Vec<_> = budgets.collect();
        let charge = Charge::new(store, &budgets, unit, cost, now.earliest()?, self.limits).await?;
        self.charge = Some(charge);
        Ok(())
    }

    /// Removes the charge and the approval of an earlier operation from the scope.
    pub(crate) fn clear(&mut self) {
        (self.charge, self.consumption) = (None, None);
    }

    /// Refuses a scope that does not serve each limit of the owner: a permission with a budget and no charge in the
    /// scope, or an operation that needs an approval and no consumption in the scope.
    pub(crate) fn ready(&self) -> Result<(), transition::Error> {
        (self.charge.is_some() || !self.budgeted()).ok_or(transition::Error::Cost)?;
        (!self.needs_approval() || self.consumption.is_some()).ok_or(transition::Error::Approval)
    }

    /// Whether a grant limits a permission of the scope with a budget.
    fn budgeted(&self) -> bool {
        let limits = |(_, grant): &(Key, Grant)| grant.budgets(&self.permissions).next().is_some();
        self.grants().any(limits)
    }

    /// The grant of the owner: the grant of the scope, or the first ancestor of the grant of a child.
    pub(crate) fn root(&self) -> &Key {
        &self.chain.first().unwrap_or(&self.grant).0
    }

    /// The key of the turn of an operation that the owner limits with a budget or an approval, or `None` with no limit:
    /// the grant of the owner. A child also charges the budgets of its ancestors, so it shares their turn.
    pub(crate) fn turn(&self) -> Option<&Key> {
        (self.budgeted() || self.needs_approval()).then(|| self.root())
    }

    /// Whether the scope charges exactly the cost that the approval of `operation` shows. With no budget, the scope or
    /// the operation can state no cost.
    pub(crate) fn charges(&self, operation: &Operation) -> bool {
        match (self.cost(), operation.cost()) {
            (Some(charged), Some(shown)) => charged == shown,
            _ => !self.budgeted(),
        }
    }

    /// The proposal of an operation of the agent that commits, with the operation identity `operation` and the request
    /// `request` of the application. The audit names the agent as the actor, its owner as a separate field, the action of
    /// the first permission of the scope, each permission, and the record of the short secret of the request. The commit
    /// reads the identity, the grant, and the policy version of the check, so a revocation, a change, or a relevant policy
    /// change before the commit refuses it, and it refuses at or after the deadline. Add the changes of the operation to
    /// the proposal. Its request is `[[[resource, action], ...], request]`, with each permission of the scope.
    /// The commit also reads each record of the decisions of the policy, so a change of one before the commit refuses it.
    ///
    /// A permission with a budget needs the charge of the cost of the operation in the scope ([`Self::charge`]). The
    /// proposal then charges each window, and the audit keeps the cost.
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
        self.ready()?;
        let mut proposal = self.proposal(operation, None, request, now)?;
        if let Some(consumption) = &self.consumption {
            consumption.apply(&mut proposal)?;
        }
        if let Some(charge) = &self.charge {
            charge.apply(&mut proposal)?;
        }
        Ok(proposal)
    }

    /// The proposal of the hold of the budget of an operation whose effect commits in a store of the application
    /// ([`grant::hold`]): the proposal of [`Self::propose`], with its checks and the charge of its windows, and the write
    /// of the record of the hold. An open hold counts against each budget as a charge does. The application checks the
    /// deadline of the hold and commits the effect in one transaction of its own store, or it commits a refusal, and
    /// then it settles the hold ([`hold::settle`]). The commit of the proposal reads the absence of the record of the
    /// hold, so the operation identity holds once, and it writes the index entry of the open hold ([`hold::Ack`]). With
    /// no charge in the scope, the hold counts in no budget, and the acknowledgement of a revocation still waits for it.
    ///
    /// The deadline is `deadline` after the earliest time of `now`, at most [`grant::DEADLINE_MAX`]: take the hold
    /// right before the commit of the application, and [`grant::DEADLINE_DEFAULT`] is enough for one transaction. It
    /// is never after the end of a window or of the scope, and it is in whole seconds. Each effect then starts in its
    /// windows and before the grant deadline. The proposal commits only before the deadline too, so a late copy of it
    /// never holds. The record of the hold stays until its settlement.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::HoldDeadline`] for a deadline over [`grant::DEADLINE_MAX`], or one that is not after the latest time of
    /// `now`. [`Error::Transition`] for each error of [`Self::propose`]. [`Error::Time`] if `now` has no bound.
    pub fn hold(
        &self,
        operation: OperationId,
        request: Value<'_>,
        deadline: Duration,
        now: Reading,
    ) -> Result<(Proposal, Hold), Error> {
        (deadline <= grant::DEADLINE_MAX).ok_or(Error::HoldDeadline)?;
        let asked = now.earliest()?.saturating_add(deadline).min(self.deadline);
        let end = self.charge.as_ref().map_or(asked, |charge| charge.end);
        let deadline = Duration::from_secs(asked.min(end).as_secs());
        (deadline > now.latest()?).ok_or(Error::HoldDeadline)?;
        let mut proposal = self.propose(operation.clone(), request, now)?;
        proposal.until(deadline);
        let grant = &self.grant.1;
        let hold = Hold {
            operation,
            agent: grant.agent.clone(),
            owner: grant.owner.clone(),
            revision: grant.revision,
            policy: grant.policy.clone(),
            // Only the owner approves an operation of the agent.
            approver: self.consumption.as_ref().map(|_| grant.owner.clone()),
            cost: self.cost().map(|(unit, cost)| (unit.clone(), cost)),
            deadline,
            settlement: Settlement::Open,
        };
        let windows = self.charge.iter().flat_map(|charge| &charge.windows);
        let held = Held {
            hold: hold.clone(),
            grants: self
                .grants()
                .map(|(key, grant)| (key.clone(), grant.revision))
                .collect(),
            windows: windows.map(|window| window.key.clone()).collect(),
        };
        held.open(&mut proposal, hold::version(&grant.version, 1))?;
        Ok((proposal, hold))
    }

    /// Whether the operation needs a one-use approval of the owner: a permission has the approval mark, or the cost of
    /// the charge in the scope ([`Self::charge`]) is over the threshold of a permission.
    #[must_use]
    pub fn needs_approval(&self) -> bool {
        let cost = self.cost().map(|(_, cost)| cost);
        self.permissions
            .iter()
            .any(|permission| permission.approval.needs(cost))
    }

    /// The unit and the cost of the charge in the scope ([`Self::charge`]), or `None`.
    #[must_use]
    pub fn cost(&self) -> Option<(&Id<Unit>, u64)> {
        self.charge.as_ref().map(|charge| (&charge.unit, charge.cost))
    }

    /// The proposal of [`Self::propose`] with no charge and no approval, whose audit names the action `action` of this
    /// library, such as the approval request of the operation, or with `None` the action of the first permission.
    pub(crate) fn proposal(
        &self,
        operation: OperationId,
        action: Option<&str>,
        request: Value<'_>,
        now: Reading,
    ) -> Result<Proposal, transition::Error> {
        let actor = Principal::Agent(self.agent().clone());
        let audit = match action {
            Some(action) => Audit::of(actor, action, now),
            None => Audit {
                actor,
                action: self.permissions[0].action.clone(),
                time: now,
            },
        };
        let permissions = self.pairs();
        let request = Value::Array(vec![permissions_to_cbor(&permissions), request]);
        let mut proposal = Proposal::start(operation, audit, &request, self.limits)?;
        proposal.attribute(self.owner().clone());
        proposal.permissions = permissions;
        proposal.secret.clone_from(&self.secret);
        let grants = self.grants().map(|(key, grant)| (key, &grant.version));
        let records = [&self.identity, &self.anchor].into_iter();
        for (key, version) in records.map(|(key, version)| (key, version)).chain(grants) {
            proposal.read(Dependency::Version(key.clone(), version.clone()))?;
        }
        proposal.read(self.retired.1.clone())?;
        proposal.read(Dependency::Policy(self.grant.1.policy.clone()))?;
        step::dependencies(&self.reads).try_for_each(|read| proposal.read(read))?;
        proposal.until(self.deadline);
        Ok(proposal)
    }

    /// The action and the resource of each permission.
    pub(crate) fn pairs(&self) -> Vec<(Id<Action>, Id<Resource>)> {
        let permissions = self.permissions.iter();
        permissions
            .map(|permission| (permission.action.clone(), permission.resource.clone()))
            .collect()
    }

    /// The agent.
    #[must_use]
    pub const fn agent(&self) -> &Id<Agent> {
        &self.grant.1.agent
    }

    /// The human owner of the agent.
    #[must_use]
    pub const fn owner(&self) -> &Id<Human> {
        &self.grant.1.owner
    }

    /// The revision of the grant.
    #[must_use]
    pub const fn revision(&self) -> Stamp {
        self.grant.1.revision
    }

    /// The audience of the credential of the request: the verifier that the request named.
    #[must_use]
    pub const fn audience(&self) -> &Id<Audience> {
        &self.audience
    }

    /// The permissions of the scope: each names its resource, its action, its budget, and the approval that the grant or
    /// the policy demands. An operation of a permission with a budget states its cost ([`Self::charge`]).
    #[must_use]
    pub fn permissions(&self) -> &[Permission] {
        &self.permissions
    }

    /// The end of the scope: the earliest of the grant deadline, the end of each permit of the owner, and the end of the
    /// credential of the agent. The scope is not valid at this time and after it.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    /// The end of the grant. The credential of the agent can end before.
    pub(crate) const fn ends(&self) -> Duration {
        self.grant.1.deadline
    }

    /// The key of the record of the grant.
    pub(crate) const fn grant_key(&self) -> &Key {
        &self.grant.0
    }

    /// The last use of the grant in the window that starts at `window` ([`grant::Usage::note`]).
    pub(crate) fn last_use(&self, window: Duration) -> LastUse {
        let (key, grant) = &self.grant;
        LastUse {
            agent: grant.agent.clone(),
            owner: grant.owner.clone(),
            revision: grant.revision,
            grant: (key.clone(), grant.version.clone()),
            ends: grant.deadline,
            window,
        }
    }
}

//! The signed grant and enrolled key of one agent, from one read of the authority store.

use alloc::vec;
use core::fmt;
use core::time::Duration;

use super::{Draft, Error, Failure, Members, Trust};
use crate::agent::Identity;
use crate::authz::{self, Policy};
use crate::cbor::Value;
use crate::cose::PublicKey;
use crate::custody::Handle;
use crate::evidence::Evidence;
use crate::grant::{self, Approval, Grant, Grants};
use crate::id::{Action, Agent, Audience, Authority, AuthorityVersion, Human, Id, Principal, Resource};
use crate::limits::Limits;
use crate::retire::{self, Retired};
use crate::store::Store;
use crate::time::{Reading, TimeError};

pub(super) const FORM: &str = "rsauthnz.trust.agent.1";

#[derive(Debug)]
pub(super) struct Member {
    grant: Grant,
    thumbprint: [u8; 32],
}

pub(super) fn member(
    value: &Value<'_>,
    authority: &Id<Authority>,
    owner: &Id<Human>,
    agent: &Id<Agent>,
    limits: Limits,
) -> Result<Option<Member>, Error> {
    if *value == Value::Null {
        return Ok(None);
    }
    let Value::Array(fields) = value else {
        return Err(Error::Form);
    };
    let [Value::Bytes(key), version, Value::Bytes(bytes)] = fields.as_slice() else {
        return Err(Error::Form);
    };
    let version = AuthorityVersion::from_cbor(version).map_err(|_| Error::Form)?;
    let grant = Grant::from_form(bytes, &version, limits).ok_or(Error::Form)?;
    (version.owner() == authority && grant.owner == *owner && grant.agent == *agent).ok_or(Error::Inconsistent)?;
    Ok(Some(Member {
        grant,
        thumbprint: (*key).try_into().map_err(|_| Error::Form)?,
    }))
}

impl Draft {
    /// Reads the identity, grant, retired algorithms, and the anchor of the agents of the owner in one store operation.
    /// Signs the absence of a grant too, and of an identity whose owner stopped its agents. A child has no offline
    /// grant: the snapshot signs its absence, because a verifier without the store cannot read the grant of each
    /// ancestor ([`Grant::chain`]). An agent that holds no key of its own has none either ([`Identity::key`]).
    /// The caller authorizes disclosure of this owner's grant to the recipient.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Form`] for an invalid record, a time error for an unbounded issue, or the store error.
    pub async fn agent<S: Store>(
        store: &mut S,
        grants: &Grants,
        owner: &Id<Human>,
        agent: &Id<Agent>,
        root: &Handle,
        now: Reading,
    ) -> Result<Self, Failure<S::Error>> {
        let issue = now.earliest()?;
        let issue = u64::try_from(issue.as_nanos()).map_err(|_| Error::Time(TimeError::Overflow))?;
        let [identity, grant, retired, anchor] = store
            .read_keys([
                &grants.agents.agent_key(agent),
                &grant::key(&grants.authority, owner, agent),
                &retire::key(&grants.authority),
                &grants.agents.anchor_key(owner),
            ])
            .await
            .map_err(Failure::Store)?;
        let retired = Retired::parse(retired.as_ref(), grants.limits)
            .ok_or(Error::Form)?
            .form();
        let identity = identity
            .as_ref()
            .map(|record| Identity::parse(agent, record, grants.limits).ok_or(Error::Form))
            .transpose()?;
        // An identity whose owner stopped its agents since its enrollment has no member: the snapshot signs its absence.
        let key = identity
            .as_ref()
            .filter(|id| id.owner == *owner && id.anchored(anchor.as_ref()))
            .and_then(Identity::key)
            .map(|key| PublicKey::MlDsa65EcdsaP256(key).thumbprint());
        let member = match (key.as_ref(), &grant) {
            (Some(key), Some(record)) => {
                let grant = Grant::parse(record, grants.limits).ok_or(Error::Form)?;
                (grant.agent == *agent && grant.owner == *owner && record.version.owner() == &grants.authority)
                    .ok_or(Error::Inconsistent)?;
                if grant.chain.is_empty() {
                    Value::Array(vec![
                        Value::Bytes(key),
                        record.version.to_cbor(),
                        Value::Bytes(&record.data),
                    ])
                } else {
                    Value::Null
                }
            }
            _ => Value::Null,
        };
        let body = Value::Array(vec![
            Value::Text(FORM),
            grants.authority.to_cbor(),
            Value::Unsigned(issue),
            owner.to_cbor(),
            agent.to_cbor(),
            member,
            Value::Bytes(&retired),
        ]);
        Ok(Self::new(root, &body, grants.limits)?)
    }
}

/// The attribution and exclusive deadline of one offline use. Check again before each pending operation or stream chunk.
#[derive(Debug)]
pub struct Read<'a> {
    /// The agent that proved possession.
    pub agent: &'a Id<Agent>,
    /// The human who authorized the grant.
    pub owner: &'a Id<Human>,
    /// The first Unix time at which any dependency ends.
    pub end: Duration,
}

impl Trust {
    /// Checks possession evidence for the expected audience, action, and resource against the latest installed grant.
    /// Verify the credential with the configured issuer key and the proof with a fresh challenge.
    /// Call this method before each use. A budget or approval requires an online commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One bounded permission search and one policy decision.
    ///
    /// # Errors
    ///
    /// Returns the trust or grant refusal, or [`OfflineError::Online`] for a permission that needs a commit. A decision
    /// of the policy that needs a record refuses with [`grant::Error::Undecided`]: the reader has no store.
    pub fn check_agent(
        &self,
        evidence: &Evidence,
        audience: &Id<Audience>,
        action: &Id<Action>,
        resource: &Id<Resource>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
    ) -> Result<Read<'_>, OfflineError> {
        let view = self.view(now).map_err(OfflineError::Trust)?;
        (now.latest().map_err(grant::Error::Time)? >= view.latest).ok_or(OfflineError::Trust(Error::Rollback))?;
        let Members::Agent(Some(member)) = &view.snapshot.members else {
            return Err(grant::Error::NoGrant.into());
        };
        let artifact = evidence.artifact().ok_or(grant::Error::Principal)?;
        let claims = artifact.claims();
        (claims.issuer == self.profile.authority).ok_or(grant::Error::Issuer)?;
        (claims.purpose == grant::purpose()).ok_or(grant::Error::Principal)?;
        (claims.audience == *audience).ok_or(grant::Error::Audience)?;
        (artifact.confirmation == Some(member.thumbprint)).ok_or(grant::Error::Key)?;
        evidence
            .remaining(&view.snapshot.retired, None)
            .map_err(grant::Error::Retired)?;
        (view.snapshot.retired)
            .issuer_accepts(artifact.issuer_key(), None)
            .ok_or(grant::Error::IssuerRetired)?;
        let request = authz::Request {
            principal: &Principal::Human(member.grant.owner.clone()),
            action,
            resource,
        };
        let decision = authz::unread(policy, &request).map_err(grant::Error::Undecided)?;
        let (permission, approval, end) =
            member
                .grant
                .permission(artifact, action, resource, &decision, now, view.latest)?;
        let limited = permission.budget.is_some() || approval != Approval::NotRequired;
        (!limited).ok_or(OfflineError::Online)?;
        Ok(Read {
            agent: &member.grant.agent,
            owner: &member.grant.owner,
            end: end.min(view.end),
        })
    }
}

/// The reason an offline use refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfflineError {
    /// The signed snapshot or the time cannot establish fresh trust.
    Trust(Error),
    /// The evidence, scope, or current owner authority refused.
    Grant(grant::Error),
    /// A budget charge or an approval needs an atomic commit.
    Online,
}

impl From<grant::Error> for OfflineError {
    fn from(error: grant::Error) -> Self {
        Self::Grant(error)
    }
}

impl fmt::Display for OfflineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Trust(error) => error.fmt(f),
            Self::Grant(error) => error.fmt(f),
            Self::Online => f.write_str("this permission requires an online commit"),
        }
    }
}

impl core::error::Error for OfflineError {}

//! Grants: the access that a human owner gives one of their agents, limited to named resource actions, audiences, and
//! a finite deadline.
//!
//! Each agent identity has at most one grant. Its owner issues it and changes it with a fresh user verification
//! ([`Grants::issue`]). Each issue or change writes a new revision, and a counter of the commit driver numbers it, so a
//! restore never gives one revision number twice. The grant keeps only the requested permissions that the owner holds
//! at the issue, and it binds the policy version of that decision.
//!
//! Effective access is the grant intersected with the current authority of the owner, under the policy version that
//! the grant binds ([`crate::authz::check_agent`]). Each check resolves the policy again: a grant holds no copy of the
//! authority of its owner. A relevant policy change raises the version, so it stops each grant of the earlier version
//! until the owner approves a new revision. A key rotation of the agent keeps its grant. A revocation of the grant
//! ([`Grants::revoke`]) or of the agent ([`crate::agent::Agents::revoke`]) ends it.
//!
//! A grant can carry an [`Allowance`]: its agent then enrolls child agents with narrower grants and no prompt of the
//! owner ([`Agents::child`](crate::agent::Agents::child)). A child grant binds the revision of the grant of each
//! ancestor ([`Grant::chain`]), so a revocation, a change, or a stop of an ancestor ends each grant below it in the same
//! commit, and a charge of a child counts in the budget of each ancestor too.
//!
//! An agent signs each request. For a client that cannot sign, such as `docker push`, one signed request gives a short
//! secret for named permissions, where the policy permits it ([`Grants::secret`]).
//!
//! The active-access page of an owner shows the sessions of [`crate::session::Sessions::list`] and the agents of
//! [`Grants::list`] together. Each commit that binds an agent identity also writes its entry under its owner, next to
//! its grant, so the page lists each agent: a new agent with no access, and each agent with its grant. Only a human
//! gives a grant: [`Grants::issue`] takes the [`Fresh`] user verification of a passkey session, and no agent has one.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::{NonZeroU64, NonZeroUsize};
use core::time::Duration;

use rscrypto::ChaCha20Rng;

use crate::account::Fresh;
use crate::agent::{self, Agents, Identity};
use crate::authz::{self, Permit, Policy};
use crate::cbor::{self, Value};
use crate::crypto;
use crate::event::Type;
use crate::id::{Action, Agent, Audience, Authority, AuthorityVersion, Human, Id, Principal, Resource};
use crate::limits::{Limit, Limits};
use crate::session::Access;
use crate::store::driver::record;
use crate::store::driver::{self, Driver, Plan, Stamp};
use crate::store::{self, Kind, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Cause, Dependency, Key, OperationId, Proposal, Recover, Recovery};

pub use self::budget::{Alone, Budget, PERIOD_MIN, Window, alone};
pub use self::credential::{Body, LIFETIME_DEFAULT, LIFETIME_MAX, Pending, Request, purpose, statement};
pub use self::history::History;
pub use self::hold::{
    Ack, DEADLINE_DEFAULT, DEADLINE_MAX, Hold, PENDING_MAX, REFUSAL_BYTES_MAX, Refusal, Settle, Settlement,
};
pub use self::secret::{SECRET_CHARS, SECRET_LIFETIME, short_secret};
pub use self::usage::{GRANULARITY_DEFAULT, LastUse, USES_DEFAULT, Usage};

pub(crate) mod budget;
mod credential;
mod history;
pub mod hold;
mod secret;
mod usage;

/// The most records of one page of [`Grants::list`]: for each agent, its entry, its grant, the last use of the grant,
/// and the slot of each child.
pub const PAGE_MAX: usize = 64;

/// The most children of one grant that live at one time ([`Allowance::children`]): one read of their slots.
pub const CHILDREN_MAX: u8 = 8;

/// The most levels of grants below a grant of the owner ([`Allowance::depth`]). A check of a child reads the grant of
/// each ancestor, so its cost grows with this bound, not with the number of agents.
pub const DEPTH_MAX: u8 = 3;

// A child enrollment reads the slots of its parent in one call.
const _: () = assert!(CHILDREN_MAX as usize <= store::READ_KEYS_MAX);

/// The bytes of the key of a grant: its kind, the locator of its owner, and 16 bytes of the digest of its agent.
const GRANT_KEY_BYTES: usize = 33;

/// The records of one range read of [`Grants::list`].
const PAGE: NonZeroUsize = NonZeroUsize::new(PAGE_MAX).expect("the bound is not zero");

/// The domain of the key of a grant.
const KEY: &str = "rsauthnz.grant.1";

/// The first item of the record form of a grant.
const FORM: &str = "rsauthnz.grant.2";

/// The domain of the locator of an owner, which starts the key of each grant of the owner.
const OWNER: &str = "rsauthnz.grant.owner.1";

/// The first item of the record form of the entry of an agent under its owner.
const ENTRY_FORM: &str = "rsauthnz.grant.agent.3";

/// The actions of the audit records.
const ISSUE: &str = "grant.issue";
const CHANGE: &str = "grant.change";
const REVOKE: &str = "grant.revoke";

/// Whether an operation of a permission needs a one-use approval of the owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Approval {
    /// The grant alone admits the operation.
    NotRequired,
    /// The operation also needs a one-use approval of the owner. The check gives the mark
    /// ([`Granted::permissions`](crate::authz::Granted::permissions)).
    Required,
    /// An operation whose cost is over this threshold, in the unit of the budget of the permission, also needs a
    /// one-use approval of the owner that binds its cost. The permission needs a budget.
    Above(u64),
}

impl Approval {
    /// This mark, or [`Self::Required`] for a `permit` that demands an approval ([`authz::Requirements::approval`]).
    pub(crate) const fn under(self, permit: &Permit) -> Self {
        if permit.requires.approval { Self::Required } else { self }
    }

    /// Whether an operation of the cost `cost` needs a one-use approval of the owner: always with the mark, and over
    /// the threshold with a threshold.
    pub(crate) fn needs(self, cost: Option<u64>) -> bool {
        match self {
            Self::NotRequired => false,
            Self::Required => true,
            Self::Above(threshold) => cost.is_some_and(|cost| cost > threshold),
        }
    }

    /// Whether this mark needs an approval of each operation that `other` needs one for.
    pub(crate) const fn covers(self, other: Self) -> bool {
        match (self, other) {
            (Self::Required, _) | (_, Self::NotRequired) => true,
            (Self::Above(mine), Self::Above(theirs)) => mine <= theirs,
            _ => false,
        }
    }

    /// The record form: 0 for no mark, 1 for the mark, and `[threshold]` for a threshold.
    fn form(self) -> Value<'static> {
        match self {
            Self::NotRequired => Value::Unsigned(0),
            Self::Required => Value::Unsigned(1),
            Self::Above(threshold) => Value::Array(vec![Value::Unsigned(threshold)]),
        }
    }

    /// The mark of the record form `value`, or `None` for another form.
    fn parse(value: &Value<'_>) -> Option<Self> {
        match value {
            Value::Unsigned(0) => Some(Self::NotRequired),
            Value::Unsigned(1) => Some(Self::Required),
            Value::Array(threshold) => match threshold.as_slice() {
                [Value::Unsigned(threshold)] => Some(Self::Above(*threshold)),
                _ => None,
            },
            _ => None,
        }
    }
}

/// What the agent of a grant can give child agents ([`Agents::child`](crate::agent::Agents::child)). A grant with no
/// allowance enrolls no child.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Allowance {
    /// The most children that live at one time: 1 to [`CHILDREN_MAX`]. The end of a child frees its place.
    pub children: u8,
    /// The most levels of grants below this one: 1 to [`DEPTH_MAX`]. A child of this grant has at most one level less.
    pub depth: u8,
    /// The least mark of each permission of a child: [`Approval::NotRequired`] lets a child act without approval where
    /// its parent can, and [`Approval::Required`] makes the owner approve each operation of a child.
    pub approval: Approval,
}

impl Allowance {
    /// Whether the allowance `child` of a child is within this one.
    const fn admits(self, child: Self) -> bool {
        child.children <= self.children && child.depth < self.depth && child.approval.covers(self.approval)
    }

    /// The record form `[children, depth, approval]`.
    pub(crate) fn form(self) -> Value<'static> {
        Value::Array(vec![
            Value::Unsigned(self.children.into()),
            Value::Unsigned(self.depth.into()),
            self.approval.form(),
        ])
    }

    /// The allowance of the record form `value`, or `None` for another form or out of its bounds.
    fn parse(value: &Value<'_>) -> Option<Self> {
        let Value::Array(items) = value else {
            return None;
        };
        let [Value::Unsigned(children), Value::Unsigned(depth), approval] = items.as_slice() else {
            return None;
        };
        let allowance = Self {
            children: u8::try_from(*children).ok()?,
            depth: u8::try_from(*depth).ok()?,
            approval: Approval::parse(approval)?,
        };
        allowance.valid().then_some(allowance)
    }

    /// Whether the counts are within [`CHILDREN_MAX`] and [`DEPTH_MAX`], and not zero.
    const fn valid(self) -> bool {
        matches!(self.children, 1..=CHILDREN_MAX) && matches!(self.depth, 1..=DEPTH_MAX)
    }
}

/// The grant of an ancestor that a child grant binds: its agent and its revision. A change of that grant gives it
/// another revision, so it ends the child.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Link {
    /// The agent of the ancestor.
    pub agent: Id<Agent>,
    /// The revision of its grant.
    pub revision: Stamp,
}

/// A resource permission of a grant: an action on a resource, both identifiers of the application.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Permission {
    /// The resource, such as a repository.
    pub resource: Id<Resource>,
    /// The action, such as `repo.read`.
    pub action: Id<Action>,
    /// Whether an operation needs a one-use approval of the owner.
    pub approval: Approval,
    /// The most that the committed operations cost in each window, or `None` for no limit. An operation of a
    /// permission with a budget states its cost ([`Granted::charge`](crate::authz::Granted::charge)), and its commit
    /// charges the budget.
    pub budget: Option<Budget>,
}

impl Permission {
    /// Whether the permission is of `action` on `resource`.
    pub(crate) fn names(&self, action: &Id<Action>, resource: &Id<Resource>) -> bool {
        self.action == *action && self.resource == *resource
    }

    /// Whether the owner limits each operation, with a budget or with an approval, so that the operation needs a commit
    /// through the store of the authority.
    pub(crate) fn limited(&self) -> bool {
        self.budget.is_some() || self.approval != Approval::NotRequired
    }
}

/// The current window of the budget of one permission of a grant ([`Grants::list`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spent {
    /// The resource of the permission.
    pub resource: Id<Resource>,
    /// The action of the permission.
    pub action: Id<Action>,
    /// The start of the window that holds the earliest time of the reading of the list, as the time since the Unix
    /// epoch.
    pub start: Duration,
    /// The end of the window, as the time since the Unix epoch.
    pub end: Duration,
    /// The sum of the committed charges of the window, in the smallest step of the unit of the budget.
    pub sum: u64,
}

/// What the owner approves for the grant of an agent ([`Grants::issue`]).
#[derive(Clone, Copy, Debug)]
pub struct Draft<'a> {
    /// The services that accept the agent under the grant: at least one, and at most [`Limits::audiences`].
    pub audiences: &'a [Id<Audience>],
    /// The resource permissions: at least one, and at most [`Limits::permissions`].
    pub permissions: &'a [Permission],
    /// The end of the grant, as the time since the Unix epoch. The issue rounds it down to a whole second.
    pub deadline: Duration,
    /// What the agent can give child agents, or `None`: it enrolls no child.
    pub allowance: Option<Allowance>,
}

/// A revision of the grant of an agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// The agent.
    pub agent: Id<Agent>,
    /// The human owner of the agent, who approved the revision.
    pub owner: Id<Human>,
    /// The services that accept the agent under the grant.
    pub audiences: Vec<Id<Audience>>,
    /// The resource permissions that the owner held at the issue of the revision.
    pub permissions: Vec<Permission>,
    /// The end of the grant, as the time since the Unix epoch.
    pub deadline: Duration,
    /// The policy version of the decision of the issue. A check refuses under another version.
    pub policy: AuthorityVersion,
    /// The time of the issue of the revision, as the time since the Unix epoch.
    pub issued: Duration,
    /// The revision number. Each issue and change takes a new one from the counter of the commit driver.
    pub revision: Stamp,
    /// What the agent can give child agents, or `None`.
    pub allowance: Option<Allowance>,
    /// The grant of each ancestor of a child, from the grant of the owner to the parent, or no link for a grant of the
    /// owner. Each check of the child reads each of them.
    pub chain: Vec<Link>,
    /// The slot of a child among the children of its parent.
    pub(crate) slot: u8,
    /// The version of the grant record.
    pub version: AuthorityVersion,
    /// The start of the window of the last use of this revision that a host recorded ([`Grants::record`]), as the time
    /// since the Unix epoch, or `None`. Only [`Grants::list`] gives it.
    pub last_use: Option<Duration>,
    /// The current window of each budget of the grant, in the order of its permissions. Only [`Grants::list`] gives it.
    pub spent: Vec<Spent>,
}

impl Grant {
    /// The record form: `["rsauthnz.grant.2", owner, agent, audiences, permissions, deadline, policy, issued]`, and for
    /// a grant with an allowance or a chain, `[allowance or null, [[agent, revision], ...], slot]` last. Each permission
    /// is `[resource, action, approval, budget]`. The approval is 0 for no mark, 1 for the mark, and `[threshold]` for a
    /// threshold. The budget is null, or `[unit, limit, window, since]`, with the period of the window in seconds, or 0
    /// for the whole grant. Each time is in whole seconds.
    fn form(&self) -> Box<[u8]> {
        let mut items = vec![
            Value::Text(FORM),
            self.owner.to_cbor(),
            self.agent.to_cbor(),
            Value::Array(self.audiences.iter().map(Id::to_cbor).collect()),
            permissions_form(&self.permissions),
            Value::Unsigned(self.deadline.as_secs()),
            self.policy.to_cbor(),
            Value::Unsigned(self.issued.as_secs()),
        ];
        if self.allowance.is_some() || !self.chain.is_empty() {
            let chain = self
                .chain
                .iter()
                .map(|link| Value::Array(vec![link.agent.to_cbor(), link.revision.to_cbor()]));
            items.push(Value::Array(vec![
                self.allowance.map_or(Value::Null, Allowance::form),
                Value::Array(chain.collect()),
                Value::Unsigned(self.slot.into()),
            ]));
        }
        cbor::form(items)
    }

    /// Whether `draft`, the grant of a child of its agent, is within this grant and its allowance: its audiences, its
    /// deadline, its allowance, and its permissions, each with a mark at least as strict as the mark of this grant and of
    /// the allowance, and a budget in the unit of the budget of this grant.
    pub(crate) fn admits(&self, draft: &Draft<'_>) -> bool {
        let Some(allowance) = self.allowance else {
            return false;
        };
        let permitted = |child: &Permission| {
            self.permissions.iter().any(|parent| {
                let units = match (&parent.budget, &child.budget) {
                    (Some(parent), Some(child)) => parent.unit == child.unit,
                    _ => true,
                };
                parent.names(&child.action, &child.resource)
                    && child.approval.covers(parent.approval)
                    && child.approval.covers(allowance.approval)
                    && units
            })
        };
        draft.deadline <= self.deadline
            && draft.audiences.iter().all(|audience| self.audiences.contains(audience))
            && draft.allowance.is_none_or(|child| allowance.admits(child))
            && draft.permissions.iter().all(permitted)
    }

    /// The budget of each of `permissions` that the grant limits with one, with the permission as the grant names it.
    pub(crate) fn budgets<'a>(
        &'a self,
        permissions: &'a [Permission],
    ) -> impl Iterator<Item = (&'a Permission, &'a Budget)> {
        self.permissions.iter().filter_map(|named| {
            let used = |permission: &Permission| permission.names(&named.action, &named.resource);
            let budget = named.budget.as_ref().filter(|_| permissions.iter().any(used));
            Some((named, budget?))
        })
    }

    /// The grant of the record `record`, or `None` for another form, or for more audiences or permissions than
    /// `limits` permit. The revision is the coordinate of the version.
    pub(crate) fn parse(record: &Record, limits: Limits) -> Option<Self> {
        Self::from_form(&record.data, &record.version, limits)
    }

    pub(crate) fn from_form(data: &[u8], version: &AuthorityVersion, limits: Limits) -> Option<Self> {
        let value = cbor::decode(data, limits).ok()?;
        let Value::Array(items) = &value else {
            return None;
        };
        let (items, delegation) = match items.as_slice() {
            [items @ .., delegation] if items.len() == 8 => (items, Some(delegation)),
            items => (items, None),
        };
        let [
            Value::Text(FORM),
            owner,
            agent,
            Value::Array(audiences),
            Value::Array(permissions),
            Value::Unsigned(deadline),
            policy,
            Value::Unsigned(issued),
        ] = items
        else {
            return None;
        };
        (audiences.len() <= limits.audiences && permissions.len() <= limits.permissions).then_some(())?;
        let permissions = parse_permissions(permissions)?;
        let (allowance, chain, slot) = match delegation {
            None => (None, Vec::new(), 0),
            Some(Value::Array(items)) => {
                let [allowance, Value::Array(chain), Value::Unsigned(slot)] = items.as_slice() else {
                    return None;
                };
                let allowance = match allowance {
                    Value::Null => None,
                    allowance => Some(Allowance::parse(allowance)?),
                };
                (chain.len() <= DEPTH_MAX.into()).then_some(())?;
                let chain = chain.iter().map(|link| {
                    let Value::Array(link) = link else { return None };
                    let [agent, revision] = link.as_slice() else {
                        return None;
                    };
                    Some(Link {
                        agent: Id::from_cbor(agent).ok()?,
                        revision: Stamp::from_cbor(revision)?,
                    })
                });
                (allowance, chain.collect::<Option<_>>()?, u8::try_from(*slot).ok()?)
            }
            Some(_) => return None,
        };
        Some(Self {
            agent: Id::from_cbor(agent).ok()?,
            owner: Id::from_cbor(owner).ok()?,
            audiences: audiences
                .iter()
                .map(|audience| Id::from_cbor(audience).ok())
                .collect::<Option<_>>()?,
            permissions,
            deadline: Duration::from_secs(*deadline),
            policy: AuthorityVersion::from_cbor(policy).ok()?,
            issued: Duration::from_secs(*issued),
            revision: Stamp::from_bytes(version.coordinate())?,
            allowance,
            chain,
            slot,
            version: version.clone(),
            last_use: None,
            spent: Vec::new(),
        })
    }
}

/// The first grant of an agent as its owner decided it ([`Grants::decide`]): the audiences, the permissions that the
/// owner held, the deadline, the policy version of the decision, and each record that the decision read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decided {
    audiences: Vec<Id<Audience>>,
    permissions: Vec<Permission>,
    deadline: Duration,
    allowance: Option<Allowance>,
    policy: AuthorityVersion,
    reads: authz::Reads,
    chain: Vec<Link>,
    slot: u8,
}

impl Decided {
    /// The grant `draft`, which ends at `deadline`, of a child of the agent of `parent` in the slot `slot` of its
    /// children: under the policy version of `parent`, with the chain of `parent` and `parent` last.
    pub(crate) fn child(draft: &Draft<'_>, deadline: Duration, parent: &Grant, slot: u8) -> Self {
        let link = Link {
            agent: parent.agent.clone(),
            revision: parent.revision,
        };
        Self {
            audiences: draft.audiences.to_vec(),
            permissions: draft.permissions.to_vec(),
            deadline,
            allowance: draft.allowance,
            policy: parent.policy.clone(),
            reads: Vec::new(),
            chain: parent.chain.iter().cloned().chain([link]).collect(),
            slot,
        }
    }

    /// The grant as a draft: the permissions that the owner held at the decision.
    #[must_use]
    pub fn draft(&self) -> Draft<'_> {
        Draft {
            audiences: &self.audiences,
            permissions: &self.permissions,
            deadline: self.deadline,
            allowance: self.allowance,
        }
    }

    /// The record form `[audiences, permissions, deadline, policy, reads, allowance or null]`, with each read `[key,
    /// version or null]`.
    pub(crate) fn form(&self) -> Value<'_> {
        let reads = self.reads.iter().map(|(key, version)| {
            Value::Array(vec![
                Value::Bytes(key.as_bytes()),
                version.as_ref().map_or(Value::Null, AuthorityVersion::to_cbor),
            ])
        });
        Value::Array(vec![
            Value::Array(self.audiences.iter().map(Id::to_cbor).collect()),
            permissions_form(&self.permissions),
            Value::Unsigned(self.deadline.as_secs()),
            self.policy.to_cbor(),
            Value::Array(reads.collect()),
            self.allowance.map_or(Value::Null, Allowance::form),
        ])
    }

    /// The decision of the record form `value`, or `None` for another form, or for more than `limits` permit.
    pub(crate) fn parse(value: &Value<'_>, limits: Limits) -> Option<Self> {
        let Value::Array(items) = value else {
            return None;
        };
        let [
            Value::Array(audiences),
            Value::Array(permissions),
            Value::Unsigned(deadline),
            policy,
            Value::Array(reads),
            allowance,
        ] = items.as_slice()
        else {
            return None;
        };
        let allowance = match allowance {
            Value::Null => None,
            allowance => Some(Allowance::parse(allowance)?),
        };
        let reads = reads.iter().map(|read| {
            let Value::Array(read) = read else { return None };
            let [Value::Bytes(key), version] = read.as_slice() else {
                return None;
            };
            let version = match version {
                Value::Null => None,
                version => Some(AuthorityVersion::from_cbor(version).ok()?),
            };
            Some((Key::new(key).ok()?, version))
        });
        (audiences.len() <= limits.audiences && permissions.len() <= limits.permissions).then_some(())?;
        Some(Self {
            audiences: audiences
                .iter()
                .map(|audience| Id::from_cbor(audience).ok())
                .collect::<Option<_>>()?,
            permissions: parse_permissions(permissions)?,
            deadline: Duration::from_secs(*deadline),
            allowance,
            policy: AuthorityVersion::from_cbor(policy).ok()?,
            reads: reads.collect::<Option<_>>()?,
            chain: Vec::new(),
            slot: 0,
        })
    }
}

/// Whether `narrower` names no audience and no permission that `wider` does not name, and no later deadline.
pub(crate) fn within(narrower: &Draft<'_>, wider: &Draft<'_>) -> bool {
    narrower.deadline <= wider.deadline
        && narrower
            .audiences
            .iter()
            .all(|audience| wider.audiences.contains(audience))
        && narrower.permissions.iter().all(|wanted| {
            let named = |named: &Permission| named.names(&wanted.action, &wanted.resource);
            wider.permissions.iter().any(named)
        })
}

/// The CBOR form of `permissions`: one `[resource, action, approval, budget]` for each, as [`Grant`] records them.
pub(crate) fn permissions_form(permissions: &[Permission]) -> Value<'_> {
    let permissions = permissions.iter().map(|permission| {
        let budget = permission.budget.as_ref().map_or(Value::Null, |budget| {
            Value::Array(vec![
                budget.unit.to_cbor(),
                Value::Unsigned(budget.limit.get()),
                Value::Unsigned(budget.window.seconds()),
                Value::Unsigned(budget.since().as_secs()),
            ])
        });
        Value::Array(vec![
            permission.resource.to_cbor(),
            permission.action.to_cbor(),
            permission.approval.form(),
            budget,
        ])
    });
    Value::Array(permissions.collect())
}

/// The permissions of their CBOR form `items` ([`permissions_form`]), or `None` for another form.
pub(crate) fn parse_permissions(items: &[Value<'_>]) -> Option<Vec<Permission>> {
    items
        .iter()
        .map(|permission| {
            let Value::Array(fields) = permission else {
                return None;
            };
            let [resource, action, approval, budget] = fields.as_slice() else {
                return None;
            };
            let approval = Approval::parse(approval)?;
            let budget = match budget {
                Value::Null => None,
                Value::Array(items) => {
                    let [
                        unit,
                        Value::Unsigned(limit),
                        Value::Unsigned(window),
                        Value::Unsigned(since),
                    ] = items.as_slice()
                    else {
                        return None;
                    };
                    let mut budget = Budget::new(
                        Id::from_cbor(unit).ok()?,
                        NonZeroU64::new(*limit)?,
                        Window::from_seconds(*window),
                    );
                    budget.start(Duration::from_secs(*since));
                    Some(budget)
                }
                _ => return None,
            };
            (budget.is_some() || !matches!(approval, Approval::Above(_))).then_some(())?;
            Some(Permission {
                resource: Id::from_cbor(resource).ok()?,
                action: Id::from_cbor(action).ok()?,
                approval,
                budget,
            })
        })
        .collect()
}

/// An agent of an owner on the active-access page ([`Grants::list`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// The current identity. Show its verified workload first, and its name as text, never as markup.
    pub identity: agent::Identity,
    /// The route of the enrollment.
    pub route: agent::Route,
    /// The grant of the agent that did not end, with the last use of its revision, or `None`: the agent has no access.
    /// Mark an agent with no grant, such as a new agent, so its owner sees it.
    pub grant: Option<Grant>,
    /// The most that the agent can do with no approval of its owner until the deadline ([`alone`]), or `None`: the agent
    /// has no grant, or it is a child, which charges the budgets of its parent.
    pub alone: Option<Alone>,
}

/// One page of the agents of an owner ([`Grants::list`]).
#[derive(Clone, Debug)]
pub struct Page {
    /// The agents, in the order of their keys.
    pub agents: Vec<Listed>,
    /// The key after which the next page starts, or `None` when no records remain.
    pub next: Option<Key>,
}

/// The grants of the agents of one authority: the authority of [`Agents`].
#[derive(Clone, Debug)]
pub struct Grants {
    pub(crate) agents: Agents,
    pub(crate) authority: Id<Authority>,
    pub(crate) limits: Limits,
}

/// The current grant of an agent before a new revision ([`Grants::revising`]): its key and record, the parsed
/// revision, the permissions with the start of each budget, and the window records whose end moves.
pub(crate) struct Revising {
    key: Key,
    record: Option<Record>,
    previous: Option<Grant>,
    owner: Id<Human>,
    agent: Id<Agent>,
    permissions: Vec<Permission>,
    moved: Vec<Key>,
}

impl Grants {
    /// The grants of the agents of `authority`, whose records and forms are within `limits`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn new(authority: Id<Authority>, limits: Limits) -> Self {
        Self {
            agents: Agents::new(authority.clone(), limits),
            authority,
            limits,
        }
    }

    /// Proposes the grant of `draft` to `agent` by its owner, the account of `fresh`, or a change of its grant. Each
    /// call writes a new revision with a number from `driver`. The grant keeps only the permissions of `draft` that
    /// `policy` permits the owner now, and binds the policy version. The commit reads the session of the verification,
    /// the agent identity, the policy version, each record that a decision of a kept permission read, and the current
    /// grant, or its absence, so two changes of one grant, or a change and a revocation, commit at most once. A change
    /// replaces the revision that it read: the restore journal ends it. After a change,
    /// [`Approvals::prune`](crate::approval::Approvals::prune) ends the approval requests of that revision. Show the
    /// [`Grant`] after the accepted commit: it holds the permissions that the grant keeps.
    ///
    /// A change of a grant that did not end keeps each budget with the same unit and window on the same permission:
    /// its windows and what each one spent. Each other budget is new, and its windows start at the earliest time of
    /// `now`. A change that moves the deadline also moves the end of the window record of each kept budget of the
    /// whole grant, and it commits before the previous deadline.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Two keyed lookups, and one policy decision for each
    /// permission of `draft`, with one read for each step of a decision that reads records. With a new budget, one keyed read of the replay floor. With a kept budget of the whole
    /// grant and a new deadline, one store call for each [`READ_KEYS_MAX`](crate::store::READ_KEYS_MAX) such budgets.
    ///
    /// # Errors
    ///
    /// [`Error::Deadline`] if the deadline is not after the latest time of `now`. [`Error::Draft`] for no audience, no
    /// permission, or one named twice, [`Error::Budget`] for a budget that is not valid, and [`Error::Limit`] for more
    /// than the limits permit. [`Error::Floor`] for a new budget that starts at or before the replay floor of the
    /// store. [`Error::NotEnrolled`] if the store holds no identity of `agent`, also for an agent of another owner.
    /// [`Error::Child`] for a child, and [`Error::Holder`] for an allowance of an agent that holds no key.
    /// [`Error::Authority`] if the owner holds none of the permissions now, and [`Error::Undecided`] for a decision
    /// over the bounds of its steps. [`Error::Record`] for a record with no
    /// valid form, [`Error::Time`] for a reading with no bound, [`Error::Driver`] if the driver does not serve,
    /// [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the verification, the agent, the draft, the policy, the time, the random source, and the counter are each one input of one issue"
    )]
    pub async fn issue<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        agent: &Id<Agent>,
        draft: &Draft<'_>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Grant), Failure<S::Error>> {
        let owner = fresh.account();
        let deadline = self.deadline(draft, now)?;
        let identity = self.identity(store, agent).await?;
        (identity.owner == *owner).ok_or(Error::NotEnrolled)?;
        identity.end.is_none().ok_or(Error::Child)?;
        (identity.fingerprint().is_some() || draft.allowance.is_none()).ok_or(Error::Holder)?;
        let (permissions, reads) = self.permitted(store, owner, draft, policy, now).await?;
        let principal = Principal::Human(owner.clone());
        let revising = self
            .revising(store, owner, agent, permissions, deadline, now, driver)
            .await?;
        let action = if revising.record.is_some() { CHANGE } else { ISSUE };
        let mut proposal = self.proposal(OperationId::random(random), principal, action, &revising.key, now)?;
        fresh.gate(&mut proposal)?;
        proposal.agent = Some(identity.name.into());
        proposal.read(Dependency::Version(self.agents.agent_key(agent), identity.version))?;
        authz::dependencies(&reads).try_for_each(|read| proposal.read(read))?;
        let (grant, plan) = self
            .revise(
                store,
                &mut proposal,
                revising,
                draft,
                deadline,
                policy.version(),
                now,
                driver,
            )
            .await?;
        Ok((proposal, plan, grant))
    }

    /// Reads the current grant of `agent` by `owner`, or its absence, before a new revision with the checked
    /// `permissions` that ends at `deadline` ([`Self::issue`]). The dead version of a grant that a peer ended raises
    /// `driver`, so the revision never refuses it. Sets the start of each budget of `permissions`, and refuses a new
    /// budget that starts at or before the replay floor of the store.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for a record with no valid form, [`Error::Time`] as for [`Self::start`], [`Error::Floor`] for a
    /// new budget at or before the floor, and [`Failure::Store`] if a read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the owner, the agent, the permissions, the deadline, the time, and the counter are each one input of one revision"
    )]
    pub(crate) async fn revising<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        agent: &Id<Agent>,
        mut permissions: Vec<Permission>,
        deadline: Duration,
        now: Reading,
        driver: &mut Driver,
    ) -> Result<Revising, Failure<S::Error>> {
        let key = key(&self.authority, owner, agent);
        // A grant that a peer ended has a dead version, which the next stamp observes, so the issue never refuses it.
        let [record, dead] = store
            .read_keys([&key, &store::ended_key(&key)])
            .await
            .map_err(Failure::Store)?;
        if let Some(dead) = &dead {
            driver.observe(&dead.version);
        }
        let previous = match &record {
            Some(record) => Some(
                Grant::parse(record, self.limits)
                    .filter(|grant| grant.agent == *agent && grant.owner == *owner)
                    .ok_or(Error::Record)?,
            ),
            None => None,
        };
        let (issued, moved) = self.start(&key, &mut permissions, previous.as_ref(), deadline, now)?;
        if let Some(issued) = issued {
            let floor = read(store, &store::floor_key()).await?;
            let end = floor.and_then(|floor| record::floor_end(&floor.data));
            // Each window that starts at or before the floor refuses each charge, so a new budget starts after it.
            end.is_some_and(|end| issued > end).ok_or(Error::Floor)?;
        }
        Ok(Revising {
            key,
            record,
            previous,
            owner: owner.clone(),
            agent: agent.clone(),
            permissions,
            moved,
        })
    }

    /// Adds to `proposal` the revision of `revising` for the audiences and the allowance of `draft`, which ends at
    /// `deadline` under the policy version `policy`: the move of each kept budget of the whole grant, the new revision
    /// with a number from `driver`, and its write. Gives the grant and the plan that ends the replaced revision.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for a budget record with no valid form, [`Error::Driver`] if the driver does not serve,
    /// [`Error::Transition`] for the proposal, and [`Failure::Store`] if a read fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the proposal, the revision, the draft, the deadline, the policy, the time, and the counter are each one input of one revision"
    )]
    pub(crate) async fn revise<S: Store>(
        &self,
        store: &mut S,
        proposal: &mut Proposal,
        revising: Revising,
        draft: &Draft<'_>,
        deadline: Duration,
        policy: &AuthorityVersion,
        now: Reading,
        driver: &mut Driver,
    ) -> Result<(Grant, Plan), Failure<S::Error>> {
        let Revising {
            key,
            record,
            previous,
            owner,
            agent,
            permissions,
            moved,
        } = revising;
        if let Some(previous) = previous.as_ref().filter(|_| !moved.is_empty()) {
            let records = store::read_all(store, &moved).await.map_err(Failure::Store)?;
            for (key, record) in moved.into_iter().zip(records) {
                let Some(record) = record else {
                    proposal.read(Dependency::Absent(key))?;
                    continue;
                };
                let (sum, writes) = budget::sum(Some(&record), self.limits)?;
                let write = budget::write(key.clone(), &self.authority, writes, sum, deadline);
                proposal.change(Dependency::Version(key, record.version), write)?;
            }
            // Expiry removes the record at the previous deadline, so the move commits before it.
            proposal.until(previous.deadline);
        }
        let revision = driver.allocate_after(record.as_ref().map(|record| &record.version))?;
        let mut grant = self.revision(
            &owner,
            &agent,
            draft.audiences,
            permissions,
            deadline,
            policy,
            now,
            revision,
        );
        grant.allowance = draft.allowance;
        self.write(proposal, &grant, record.as_ref())?;
        let plan = Plan {
            replaced: record.map(|_| key).into_iter().collect(),
            ..Plan::default()
        };
        Ok((grant, plan))
    }

    /// Decides the first grant `draft` of an agent of `owner` at `now`, at the approval of its enrollment or in a
    /// pairing offer: the permissions of `draft` that `policy` permits the owner now, under the version of `policy`.
    /// The commit that writes the agent identity writes the grant too ([`Agents::finish`], [`Agents::pair`]). It reads
    /// the policy version and each record that the decision read, as the commit of [`Self::issue`] does. So a change of
    /// the authority of the owner before it makes it conflict, and the grant is within that authority at its commit.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One policy decision for each permission of `draft`.
    ///
    /// # Errors
    ///
    /// [`Error::Deadline`], [`Error::Draft`], [`Error::Budget`], and [`Error::Limit`] as for [`Self::issue`].
    /// [`Error::Authority`] if the owner holds none of the permissions now, and [`Error::Undecided`] for a decision over
    /// its bounds. [`Error::Time`] for a reading with no bound, and [`Failure::Store`] if a read fails.
    pub async fn decide<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        draft: &Draft<'_>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
    ) -> Result<Decided, Failure<S::Error>> {
        let deadline = self.deadline(draft, now)?;
        let (permissions, reads) = self.permitted(store, owner, draft, policy, now).await?;
        Ok(Decided {
            audiences: draft.audiences.to_vec(),
            permissions,
            deadline,
            allowance: draft.allowance,
            policy: policy.version().clone(),
            reads,
            chain: Vec::new(),
            slot: 0,
        })
    }

    /// Adds the first grant `decided` of `agent` from `owner` to `proposal`, the commit that writes the identity of the
    /// agent at `now`. It reads the policy version and each record of the decision, and the absence of a grant. A new
    /// budget starts at the earliest time of `now`, after the replay floor. `driver` gives the revision.
    #[expect(
        clippy::too_many_arguments,
        reason = "the store, the owner, the agent, the decision, the time, the driver, and the proposal are each one input of one grant"
    )]
    pub(crate) async fn first<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        agent: &Id<Agent>,
        decided: &Decided,
        now: Reading,
        driver: &mut Driver,
        proposal: &mut Proposal,
    ) -> Result<Grant, Failure<S::Error>> {
        (now.latest()? < decided.deadline).ok_or(Error::Deadline)?;
        let key = key(&self.authority, owner, agent);
        let mut permissions = decided.permissions.clone();
        let (issued, _) = self.start(&key, &mut permissions, None, decided.deadline, now)?;
        if let Some(issued) = issued {
            let floor = read(store, &store::floor_key()).await?;
            let end = floor.and_then(|floor| record::floor_end(&floor.data));
            end.is_some_and(|end| issued > end).ok_or(Error::Floor)?;
        }
        let revision = driver.allocate()?;
        let mut grant = self.revision(
            owner,
            agent,
            &decided.audiences,
            permissions,
            decided.deadline,
            &decided.policy,
            now,
            revision,
        );
        grant.allowance = decided.allowance;
        grant.chain.clone_from(&decided.chain);
        grant.slot = decided.slot;
        authz::dependencies(&decided.reads).try_for_each(|read| proposal.read(read))?;
        self.write(proposal, &grant, None)?;
        Ok(grant)
    }

    /// Sets the start of each budget of `permissions`, for a grant at `grant` that ends at `deadline`. A budget with
    /// the unit and the window of the budget of the same permission of `previous`, the revision that a change replaces,
    /// keeps its start when `previous` did not end at `now`. Each other budget starts at the earliest time of `now` in
    /// whole seconds. Gives that start when a budget is new, and the key of the window record of each kept budget of
    /// the whole grant whose end moves to `deadline`.
    ///
    /// # Errors
    ///
    /// [`Error::Time`] for a reading with no bound.
    fn start(
        &self,
        grant: &Key,
        permissions: &mut [Permission],
        previous: Option<&Grant>,
        deadline: Duration,
        now: Reading,
    ) -> Result<(Option<Duration>, Vec<Key>), Error> {
        let issued = Duration::from_secs(now.earliest()?.as_secs());
        let latest = now.latest()?;
        let live = previous.filter(|previous| latest < previous.deadline);
        let (mut new, mut moved) = (false, Vec::new());
        for permission in permissions {
            let Permission {
                resource,
                action,
                budget: Some(budget),
                ..
            } = permission
            else {
                continue;
            };
            let kept = live
                .and_then(|previous| {
                    let same = |earlier: &&Permission| earlier.names(action, resource);
                    previous.permissions.iter().find(same)?.budget.as_ref()
                })
                .filter(|earlier| earlier.unit == budget.unit && earlier.window == budget.window);
            budget.start(kept.map_or(issued, Budget::since));
            new |= kept.is_none();
            let extended = live.is_some_and(|previous| previous.deadline != deadline);
            if kept.is_some() && extended && budget.window == Window::Grant {
                moved.push(budget.key(grant, resource, action, budget.since()));
            }
        }
        Ok((new.then_some(issued), moved))
    }

    /// Proposes the revocation of the grant of `agent` by its owner, the signed-in human of `access`. The commit ends
    /// the grant at the revision that the proposal read, so the restore journal keeps the end, and a change that
    /// read the same revision conflicts. After it, [`Approvals::prune`](crate::approval::Approvals::prune) ends the
    /// approval requests of that revision. The proposal reads the session, so a revocation from a session that ended
    /// refuses.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of two keys, and its commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoGrant`] if `agent` has no grant of the owner, also for an agent of another owner. [`Error::Record`]
    /// for a record with no valid form, [`Error::Transition`] for the proposal, and [`Failure::Store`] if the read
    /// fails.
    pub async fn revoke<S: Store>(
        &self,
        store: &mut S,
        access: &Access,
        agent: &Id<Agent>,
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        let owner = access.session().account();
        let (key, identity_key) = (key(&self.authority, owner, agent), self.agents.agent_key(agent));
        let read = store.read_keys([&key, &identity_key]).await;
        let [record, identity] = read.map_err(Failure::Store)?;
        let record = record.ok_or(Error::NoGrant)?;
        let grant = Grant::parse(&record, self.limits)
            .filter(|grant| grant.agent == *agent && grant.owner == *owner)
            .ok_or(Error::Record)?;
        let actor = Principal::Human(owner.clone());
        let mut proposal = self.proposal(OperationId::random(random), actor, REVOKE, &key, now)?;
        let identity = identity.and_then(|identity| Identity::parse(agent, &identity, self.limits));
        proposal.agent = identity.map(|identity| identity.name.into());
        access.gate(&mut proposal)?;
        proposal.end(key, record.version)?;
        proposal.event(Type::GrantRevoked, &[("user", owner), ("application", agent)]);
        self.free(store, &grant, &mut proposal).await?;
        Ok((proposal, Plan::default()))
    }

    /// Adds to `proposal` the end of the slot of the child grant `grant` among the children of its parent, when the slot
    /// still holds it: the parent can then enroll another child.
    pub(crate) async fn free<S: Store>(
        &self,
        store: &mut S,
        grant: &Grant,
        proposal: &mut Proposal,
    ) -> Result<(), Failure<S::Error>> {
        let Some(parent) = grant.chain.last() else {
            return Ok(());
        };
        let key = slot_key(&self.authority, &grant.owner, &parent.agent, grant.slot);
        let record = read(store, &key).await?;
        if let Some(record) =
            record.filter(|record| slot_parse(&record.data).is_some_and(|(_, child)| child == grant.agent))
        {
            proposal.end(key, record.version)?;
        }
        Ok(())
    }

    /// The acknowledgement at `now` of the end or the change of the grant of `agent` of `owner`, or of the end of each
    /// grant of `owner` with `None`: each open hold of the grant that the change ended, which is each one with no live
    /// grant, and each one of an earlier revision of a live grant ([`hold::Ack`]).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of the grant, and the reads of
    /// [`hold::Ack`].
    ///
    /// # Errors
    ///
    /// [`Error::Record`] for a record with no valid form, [`Error::Time`] if `now` has no bound, and [`Failure::Store`]
    /// if a read fails.
    pub async fn ack<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        agent: Option<&Id<Agent>>,
        now: Reading,
    ) -> Result<hold::Ack, Failure<S::Error>> {
        let Some(agent) = agent else {
            return hold::ack(
                store,
                &hold::prefix(&locator(&self.authority, owner)),
                |_| true,
                now,
                self.limits,
            )
            .await;
        };
        let key = key(&self.authority, owner, agent);
        let live = read(store, &key)
            .await?
            .and_then(|record| Grant::parse(&record, self.limits));
        let live = live.map(|grant| grant.revision);
        // An entry under the grant is of a hold of its agent, or of a child below it: each names the revision it read.
        let covers =
            |held: &hold::Held| live.is_none_or(|live| held.revision(&key).is_none_or(|revision| revision < live));
        hold::ack(store, &hold::prefix(&key.as_bytes()[1..]), covers, now, self.limits).await
    }

    /// Lists the agents of the owner, the signed-in human of `access`: each agent with its identity, and with its grant
    /// that did not end at `now`, the last use of its revision ([`Grant::last_use`]), and the window that holds the
    /// earliest time of `now` of each budget, with what it spent ([`Grant::spent`]). It also gives the most that the
    /// agent can still do with no approval ([`Listed::alone`]). The page starts after `after`, or at the first key. Show
    /// it on the active-access page with the sessions of [`crate::session::Sessions::list`].
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One range read of at most [`PAGE_MAX`] records: for each
    /// agent, its grant, the last use of the grant, and its entry, next to each other. A full page that ends within the
    /// records of an agent leaves that agent to the next page. Then one store call for each
    /// [`READ_KEYS_MAX`](crate::store::READ_KEYS_MAX) identities and budgets of the agents of the page, and the anchor
    /// of the agents of the owner: an agent of an anchor that a stop ended is not listed.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] if a record has no valid form, or a grant has no entry. [`Error::Time`] if `now` has no bound,
    /// and [`Failure::Store`] if a read fails.
    pub async fn list<S: Store>(
        &self,
        store: &mut S,
        access: &Access,
        after: Option<&Key>,
        now: Reading,
    ) -> Result<Page, Failure<S::Error>> {
        let (earliest, latest) = (now.earliest()?, now.latest()?);
        let owner = access.session().account();
        let prefix = self.owned(owner);
        let records = store.range(&prefix, after, PAGE).await.map_err(Failure::Store)?;
        let full = records.len() == PAGE_MAX;
        let mut records = &records[..];
        if full && let Some((last, _)) = records.last() {
            // An agent has at most 3 records and a slot for each child, so a full page holds another agent.
            let kept = records.iter().rposition(|(key, _)| agent_of(key) != agent_of(last));
            records = &records[..kept.map_or(records.len(), |at| at + 1)];
        }
        let next = full.then(|| records.last().map(|(key, _)| key.clone())).flatten();
        let mut keys = vec![self.agents.anchor_key(owner)];
        let mut entries = Vec::new();
        for group in records.chunk_by(|(a, _), (b, _)| agent_of(a) == agent_of(b)) {
            let (mut grant, mut used, mut entry) = (None, None, None);
            for (key, record) in group {
                match key.as_bytes().get(GRANT_KEY_BYTES..) {
                    Some([]) => grant = Some(Grant::parse(record, self.limits).ok_or(Error::Record)?),
                    Some(USE) => used = Some(usage::parse_use(record, self.limits).ok_or(Error::Record)?),
                    // The records of a child end with its grant, and expiry removes them one by one.
                    Some(ENTRY) if store::expired(record.end, now) => {}
                    Some(ENTRY) => entry = Some(entry_parse(record, self.limits).ok_or(Error::Record)?),
                    Some([SLOT, _]) => {}
                    _ => return Err(Error::Record.into()),
                }
            }
            let Some((agent, route)) = entry else {
                // A last use whose agent ended stays until its own end.
                grant
                    .is_none_or(|grant| latest >= grant.deadline)
                    .ok_or(Error::Record)?;
                continue;
            };
            keys.push(self.agents.agent_key(&agent));
            if let Some(grant) = &mut grant {
                (grant.agent == agent && grant.owner == *owner).ok_or(Error::Record)?;
                if let Some((revision, window)) = used {
                    grant.last_use = (revision == grant.revision).then_some(window);
                }
            }
            let mut grant = grant.filter(|grant| latest < grant.deadline);
            if let Some(grant) = &mut grant {
                let at = key(&self.authority, owner, &agent);
                for permission in &grant.permissions {
                    let Some(budget) = &permission.budget else {
                        continue;
                    };
                    let (start, end, _) = budget.window(earliest, grant.deadline);
                    keys.push(budget.key(&at, &permission.resource, &permission.action, start));
                    grant.spent.push(Spent {
                        resource: permission.resource.clone(),
                        action: permission.action.clone(),
                        start,
                        end,
                        sum: 0,
                    });
                }
            }
            entries.push((agent, route, grant));
        }
        let records = store::read_all(store, &keys).await.map_err(Failure::Store)?;
        let mut records = records.into_iter();
        let anchor = records.next().flatten();
        let mut agents = Vec::new();
        for (agent, route, mut grant) in entries {
            let identity = records.next().flatten();
            for spent in grant.iter_mut().flat_map(|grant| &mut grant.spent) {
                spent.sum = budget::sum(records.next().flatten().as_ref(), self.limits)?.0;
            }
            // A revocation can end the agent after the range read.
            let Some(identity) = identity else { continue };
            let identity = agent::Identity::parse(&agent, &identity, self.limits).ok_or(Error::Record)?;
            // The one stop of the owner ended an agent of an earlier anchor: its records stay, and serve nothing.
            if identity.anchored(anchor.as_ref()) {
                let own = grant.as_ref().filter(|grant| grant.chain.is_empty());
                let alone = own.map(|grant| alone([grant], earliest));
                agents.push(Listed {
                    identity,
                    route,
                    grant,
                    alone,
                });
            }
        }
        Ok(Page { agents, next })
    }

    /// The prefix of the grants of `owner` and of the records that follow each one: the last use, the entry of the
    /// agent, and the slots of its children.
    pub(crate) fn owned(&self, owner: &Id<Human>) -> Key {
        store::prefix(Kind::Grant, &locator(&self.authority, owner))
    }

    /// The key of the identity record of the agent whose entry is `record` at `key`, or `None` for another record.
    pub(crate) fn identity_key(&self, key: &Key, record: &Record) -> Option<Key> {
        let entry = Kind::of(key) == Some(Kind::Grant) && key.as_bytes().get(GRANT_KEY_BYTES..) == Some(ENTRY);
        let (agent, _) = entry.then(|| entry_parse(record, self.limits))??;
        Some(self.agents.agent_key(&agent))
    }

    /// The deadline of `draft` in whole seconds, after the checks of its bounds.
    ///
    /// # Errors
    ///
    /// [`Error::Time`], [`Error::Deadline`], [`Error::Draft`], and [`Error::Limit`] as for [`Self::issue`].
    pub(crate) fn deadline(&self, draft: &Draft<'_>, now: Reading) -> Result<Duration, Error> {
        let latest = now.latest()?;
        let deadline = Duration::from_secs(draft.deadline.as_secs());
        (latest < deadline).ok_or(Error::Deadline)?;
        self.bounds(draft)?;
        Ok(deadline)
    }

    /// The permissions of `draft` that `policy` permits `owner` at `now`, each with the approval that its permit demands,
    /// and each record that their decisions read. Each permission is one decision in steps ([`authz::Policy::step`]).
    ///
    /// # Errors
    ///
    /// [`Error::Time`], [`Error::Authority`], and [`Error::Undecided`] as for [`Self::issue`]. [`Failure::Store`] if a
    /// read fails.
    pub(crate) async fn permitted<S: Store>(
        &self,
        store: &mut S,
        owner: &Id<Human>,
        draft: &Draft<'_>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
    ) -> Result<(Vec<Permission>, authz::Reads), Failure<S::Error>> {
        let latest = now.latest()?;
        let principal = Principal::Human(owner.clone());
        let (mut permissions, mut reads) = (Vec::new(), Vec::new());
        for permission in draft.permissions {
            let request = authz::Request {
                principal: &principal,
                action: &permission.action,
                resource: &permission.resource,
            };
            let (decision, read) = authz::decide(store, policy, &request).await?;
            if let Some(permit) = decision.valid(&request, latest) {
                let approval = permission.approval.under(permit);
                permissions.push(Permission {
                    approval,
                    ..permission.clone()
                });
                reads.extend(read);
            }
        }
        (!permissions.is_empty()).ok_or(Error::Authority)?;
        Ok((permissions, reads))
    }

    /// The revision `revision` of the grant to `agent` by `owner` of the audiences of `draft`, the checked
    /// `permissions`, and `deadline`, under the version of `policy`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the owner, the agent, the draft, its checked permissions and deadline, the policy, the time, and the revision are each one field of a revision"
    )]
    pub(crate) fn revision(
        &self,
        owner: &Id<Human>,
        agent: &Id<Agent>,
        audiences: &[Id<Audience>],
        permissions: Vec<Permission>,
        deadline: Duration,
        policy: &AuthorityVersion,
        now: Reading,
        revision: Stamp,
    ) -> Grant {
        Grant {
            agent: agent.clone(),
            owner: owner.clone(),
            audiences: audiences.to_vec(),
            permissions,
            deadline,
            policy: policy.clone(),
            issued: Duration::from_secs(now.estimate().as_secs()),
            revision,
            allowance: None,
            chain: Vec::new(),
            slot: 0,
            version: revision.version(self.authority.clone()),
            last_use: None,
            spent: Vec::new(),
        }
    }

    /// Adds to `proposal` the read of the policy version of `grant` and of `previous`, the current grant record, or of
    /// the absence of a grant, and the write of `grant`, which ends at its deadline.
    pub(crate) fn write(&self, proposal: &mut Proposal, grant: &Grant, previous: Option<&Record>) -> Result<(), Error> {
        let key = key(&self.authority, &grant.owner, &grant.agent);
        let event = if previous.is_some() {
            Type::GrantChanged
        } else {
            Type::GrantIssued
        };
        proposal.event(event, &[("user", &grant.owner), ("application", &grant.agent)]);
        proposal.read(Dependency::Policy(grant.policy.clone()))?;
        let previous = previous.map(|record| &record.version);
        proposal.write(key, previous, grant.version.clone(), Some(grant.deadline), grant.form())?;
        Ok(())
    }

    /// Refuses a draft with no audience or no permission, one named twice, an allowance out of its bounds, more than the
    /// limits permit, or a budget that is not valid: a threshold with no budget, or a period under [`PERIOD_MIN`] or not
    /// of whole seconds.
    fn bounds(&self, draft: &Draft<'_>) -> Result<(), Error> {
        let Draft {
            audiences,
            permissions,
            allowance,
            ..
        } = draft;
        allowance.is_none_or(Allowance::valid).ok_or(Error::Draft)?;
        (audiences.len() <= self.limits.audiences).ok_or(Error::Limit(Limit::Audiences))?;
        (permissions.len() <= self.limits.permissions).ok_or(Error::Limit(Limit::Permissions))?;
        let distinct = |count: usize, same: &dyn Fn(usize, usize) -> bool| {
            count > 0 && (0..count).all(|i| (i + 1..count).all(|j| !same(i, j)))
        };
        let audiences_distinct = distinct(audiences.len(), &|i, j| audiences[i] == audiences[j]);
        let permissions_distinct = distinct(permissions.len(), &|i, j| {
            permissions[i].names(&permissions[j].action, &permissions[j].resource)
        });
        (audiences_distinct && permissions_distinct).ok_or(Error::Draft)?;
        let budget_valid = |permission: &Permission| match (&permission.budget, permission.approval) {
            (None, Approval::Above(_)) => false,
            (None, _) => true,
            (Some(budget), _) => match budget.window {
                Window::Grant => true,
                Window::Period(period) => period >= PERIOD_MIN && period.subsec_nanos() == 0,
            },
        };
        permissions.iter().all(budget_valid).ok_or(Error::Budget)
    }

    /// The current identity of `agent`.
    async fn identity<S: Store>(&self, store: &mut S, agent: &Id<Agent>) -> Result<agent::Identity, Failure<S::Error>> {
        self.agents
            .identity(store, agent)
            .await
            .map_err(|failure| match failure {
                agent::Failure::Refused(agent::Error::NotEnrolled) => Failure::Refused(Error::NotEnrolled),
                agent::Failure::Refused(_) => Failure::Refused(Error::Record),
                agent::Failure::Store(error) => Failure::Store(error),
            })
    }

    /// A proposal of `actor` for `action` on the grant at `key`. Its request is `[authority, key]`.
    fn proposal(
        &self,
        operation: OperationId,
        actor: Principal,
        action: &str,
        key: &Key,
        now: Reading,
    ) -> Result<Proposal, Error> {
        let audit = Audit::of(actor, action, now);
        let request = Value::Array(vec![self.authority.to_cbor(), Value::Bytes(key.as_bytes())]);
        Proposal::new(operation, audit, &request, self.limits).map_err(Error::Transition)
    }
}

/// The key of the grant of `agent` from `owner` under `authority`: [`Kind::Grant`] with the locator of the owner, then
/// 16 bytes of the SHA-256 digest of `["rsauthnz.grant.1", authority, agent]`. The locator starts the key, so the
/// grants of one owner are one range.
pub(crate) fn key(authority: &Id<Authority>, owner: &Id<Human>, agent: &Id<Agent>) -> Key {
    let digest = crypto::sha256(&cbor::form([Value::Text(KEY), authority.to_cbor(), agent.to_cbor()]));
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(&locator(authority, owner));
    bytes[16..].copy_from_slice(&digest[..16]);
    Kind::Grant.hash_key(&bytes)
}

/// The suffix of the key of the last use of a grant, after the key of the grant.
const USE: &[u8] = &[0];

/// The part of `key` that names its agent: the key of the grant of the agent, which starts the key of each record of the
/// agent under its owner.
fn agent_of(key: &Key) -> Option<&[u8]> {
    key.as_bytes().get(..GRANT_KEY_BYTES)
}

/// The suffix of the key of the entry of an agent, after the key of its grant.
const ENTRY: &[u8] = &[1];

/// The key of the entry of `agent` under its owner `owner`: the key of its grant and the byte 1, so the entry comes
/// after the grant and its last use.
pub(crate) fn entry_key(authority: &Id<Authority>, owner: &Id<Human>, agent: &Id<Agent>) -> Key {
    Key::new(&[key(authority, owner, agent).as_bytes(), ENTRY].concat()).expect("a key of 34 bytes is valid")
}

/// The byte after the key of the grant of a parent that starts the key of the slot of a child.
const SLOT: u8 = 2;

/// The first item of the record form of the slot of a child.
const SLOT_FORM: &str = "rsauthnz.grant.slot.1";

/// The key of the slot `slot` of the children of `parent` of `owner`: the key of the grant of the parent, the byte 2,
/// and the slot, so the slots come after the entry of the parent.
pub(crate) fn slot_key(authority: &Id<Authority>, owner: &Id<Human>, parent: &Id<Agent>, slot: u8) -> Key {
    Key::new(&[key(authority, owner, parent).as_bytes(), &[SLOT, slot]].concat()).expect("a key of 35 bytes is valid")
}

/// The record of the slot of the child `child` of the revision `revision` of the grant of its parent:
/// `["rsauthnz.grant.slot.1", revision, child]`. A slot of another revision is free: the change of the grant ended
/// that child.
pub(crate) fn slot_record(revision: Stamp, child: &Id<Agent>) -> Box<[u8]> {
    cbor::form([Value::Text(SLOT_FORM), revision.to_cbor(), child.to_cbor()])
}

/// The revision and the child of the slot record `data`, or `None` for another form.
pub(crate) fn slot_parse(data: &[u8]) -> Option<(Stamp, Id<Agent>)> {
    let Ok(Value::Array(items)) = cbor::decode(data, Limits::default()) else {
        return None;
    };
    let [Value::Text(SLOT_FORM), revision, child] = items.as_slice() else {
        return None;
    };
    Some((Stamp::from_cbor(revision)?, Id::from_cbor(child).ok()?))
}

/// Adds to `proposal` the entry of the new agent `identity` under its owner, which enrolled on `route`, read as absent,
/// or at the version `previous` of an entry that a stop of the owner left. Its form is `[ENTRY_FORM, agent, route]`, with
/// the number of the route. A revocation of the agent ends it, and the entry of a child ends with its grant.
pub(crate) fn enter(
    proposal: &mut Proposal,
    authority: &Id<Authority>,
    identity: &agent::Identity,
    route: agent::Route,
    previous: Option<&AuthorityVersion>,
) -> Result<(), transition::Error> {
    let key = entry_key(authority, &identity.owner, &identity.agent);
    let data = cbor::form([
        Value::Text(ENTRY_FORM),
        identity.agent.to_cbor(),
        Value::Unsigned(route.number()),
    ]);
    proposal.write(key, previous, identity.version.clone(), identity.end, data)
}

/// The agent and the route of the entry record `record`, or `None` for another form within `limits`.
fn entry_parse(record: &Record, limits: Limits) -> Option<(Id<Agent>, agent::Route)> {
    let value = cbor::decode(&record.data, limits).ok()?;
    let Value::Array(items) = &value else {
        return None;
    };
    let [Value::Text(ENTRY_FORM), agent, Value::Unsigned(route)] = items.as_slice() else {
        return None;
    };
    Some((Id::from_cbor(agent).ok()?, agent::Route::from_number(*route)?))
}

/// The locator of `owner` under `authority`: 16 bytes of the SHA-256 digest of `["rsauthnz.grant.owner.1", authority,
/// owner]`.
fn locator(authority: &Id<Authority>, owner: &Id<Human>) -> [u8; 16] {
    let digest = crypto::sha256(&cbor::form([Value::Text(OWNER), authority.to_cbor(), owner.to_cbor()]));
    *digest.first_chunk().expect("a digest has 32 bytes")
}

/// The keyed read of `key`.
async fn read<S: Store>(store: &mut S, key: &Key) -> Result<Option<Record>, Failure<S::Error>> {
    store.read(key).await.map_err(Failure::Store)
}

/// The cause of a refused grant operation. No error holds a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The draft has no audience or no permission, names one twice, or has an allowance with no child, more than
    /// [`CHILDREN_MAX`] children, no level, or more than [`DEPTH_MAX`] levels.
    Draft,
    /// The draft has more audiences or permissions than the limits permit. Or a request of an agent names no permission,
    /// or more than [`PERMISSIONS_MAX`](authz::PERMISSIONS_MAX).
    Limit(Limit),
    /// The deadline is not after the time of the reading. A grant always ends.
    Deadline,
    /// The owner holds none of the requested permissions now, or does not hold the permission of a use now.
    Authority,
    /// The budget of a permission of the draft is not valid: a threshold with no budget, or a period under
    /// [`PERIOD_MIN`] or not of whole seconds.
    Budget,
    /// A new budget starts at the earliest time of the reading, and that time is not after the replay floor of the
    /// store: a start or a restore set it some seconds ago. Propose again in a moment.
    Floor,
    /// The unit of the cost of the operation is not the unit of each budget of its permissions.
    Unit,
    /// The cost of the operation is over the rest of the budget in its window, so nothing is charged. The next window
    /// has the full limit, or the owner can raise the limit.
    Spent,
    /// The window of the budget started at or before the replay floor of the store: a restore can have lost charges of
    /// it, so each charge of the window refuses until it ends. The next window has the full limit.
    Restored,
    /// The authority retired each primitive of the key of the agent, of the issuer key of its credential, or of its
    /// proof ([`crate::retire`]). The agent rotates its key under an accepted composite, or enrolls again.
    Retired(crate::crypto::Primitive),
    /// An emergency rotation retired the issuer key of the credential or the token ([`crate::auth::issuer`]). The agent
    /// gets a new credential with its key, and a client of the bridge a new token with its refresh token.
    IssuerRetired,
    /// The store holds no identity of the agent, or the agent has another owner. The answer is the same, so it tells
    /// no other human that the agent exists.
    NotEnrolled,
    /// The agent has no grant: its owner gave none, revoked it, or the agent was revoked.
    NoGrant,
    /// The evidence is not of the credential of an agent: a human or a workload has no grant.
    Principal,
    /// Another authority issued the credential of the agent.
    Issuer,
    /// The credential names another owner than the identity of the agent.
    Owner,
    /// The key that proved the possession of the credential is not the current key of the agent: a rotation replaced
    /// it. The agent proves its current key.
    Key,
    /// The proof does not fit the holder of the agent: an enrolled agent presents a bearer token, a client agent of the
    /// bearer bridge presents a proof of possession, or a client agent asks for an agent credential. Or a run of a
    /// workload names an agent with its own key, the agent of a workload names no run, or the draft of an agent that
    /// holds no key has an allowance, which only the proof of a key can use.
    Holder,
    /// The token of a run has another issuer, subject, or claim than the workload that the owner approved. Compare the
    /// claims of the token with the approval.
    Workload,
    /// The agent is a child of another agent, and the grant of a child never changes. Its parent ends the child, and
    /// enrolls a new one ([`Agents::child`]).
    Child,
    /// The credential names another revision than the current revision of the grant: a change replaced it. The agent
    /// gets a credential of the current revision.
    Revision,
    /// The deadline of the grant passed, or the deadline of the scope of a request: the end of the permit of the owner
    /// or of the credential of the agent. The owner can approve a new revision, or the agent gets a new credential.
    Expired,
    /// The grant does not name the audience.
    Audience,
    /// The grant does not name the action on the resource.
    Permission,
    /// A short secret does not serve the request: the policy permits none for the action
    /// ([`Permit::secret`](authz::Permit::secret)), the secret does not name the action on the resource, or the request
    /// asks for a secret. The agent signs the request.
    Unsigned,
    /// The text is no current short secret: it ended, a restore ended it, or it never was one. The agent signs a request
    /// for a new one ([`Grants::secret`]).
    Secret,
    /// This build on this CPU cannot encode a short secret with data-independent timing.
    Dit,
    /// The owner limits the action with a budget or an approval of each operation, and the path of the request serves
    /// no such limit: [`Auth::agent`](crate::auth::Auth::agent), or a use of a scope with no charge or no approval
    /// ([`Granted::enforce`](crate::authz::Granted::enforce)).
    Limited,
    /// The grant binds another policy version: a relevant policy change stopped it. The owner can approve a new
    /// revision. A use of a scope also gives it after a change of a record that the decision of the policy read: check
    /// again.
    Policy,
    /// The check cannot finish the decision of the policy ([`authz::Policy::step`]).
    Undecided(authz::Undecided),
    /// A record has no valid form. Restore the store from a snapshot.
    Record,
    /// The lifetime of a credential request is past [`LIFETIME_MAX`] or under one second. Ask for a shorter or a longer
    /// one, or for the default.
    Lifetime,
    /// The granularity of a [`Usage`] is not a whole number of seconds, at least one.
    Granularity,
    /// The JSON body of a credential request is not a request ([`Body::parse`]).
    Malformed,
    /// The credential format refused: the proof of a request, the draft, or the signature of custody. An issuer key of
    /// SLH-DSA refuses with [`crate::credential::Error::Profile`]: it signs no credential.
    Credential(crate::credential::Error),
    /// The reading of the time has no bound. Use a reading with a bound.
    Time(TimeError),
    /// The deadline of a hold is longer than [`DEADLINE_MAX`], or it leaves no time: the window of the budget or the
    /// grant ends before the latest time of the reading.
    HoldDeadline,
    /// The store holds no hold of the operation: no hold was taken, its record ended after its settlement, or a restore
    /// lost it. A void refuses with it only when an operation that is not a hold has the identity.
    NoHold,
    /// The hold was settled the other way: a capture after a void, or a void after a capture.
    Settled,
    /// The refusal of a void names no reference, or one longer than [`REFUSAL_BYTES_MAX`] bytes.
    Refusal,
    /// The commit driver does not serve, or its counter has no next value.
    Driver(driver::Error),
    /// The proposal refuses. The error gives the recovery.
    Transition(transition::Error),
}

crate::store::converts! {
    Error:
        Limit(Limit),
        Undecided(authz::Undecided),
        Credential(crate::credential::Error),
        Time(TimeError),
        Driver(driver::Error),
        Transition(transition::Error),
}

impl Recover for Error {
    /// The recovery of the proposal after [`Error::Transition`], and of the driver after [`Error::Driver`]. Wait after
    /// [`Error::Floor`]. Refuse each other request: it refuses again until the owner, the policy, or the window changes.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Transition(error) => error.recovery(),
            Self::Driver(error) => error.recovery(),
            Self::Floor => Recovery::Wait,
            _ => Recovery::Refuse,
        }
    }

    fn cause(&self) -> Option<Cause> {
        match self {
            Self::Spent => Some(Cause::BudgetSpent),
            Self::Expired | Self::NoGrant => Some(Cause::GrantEnded),
            Self::Workload => Some(Cause::WorkloadMismatch),
            Self::Transition(error) => error.cause(),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Draft => f.write_str("the draft has no audience or no permission, or names one twice"),
            Self::Limit(limit) => write!(f, "the draft or the request passes a bound: {limit:?}"),
            Self::Deadline => f.write_str("the deadline of the grant is not after the time of the reading"),
            Self::Authority => f.write_str("the owner does not hold the permission now"),
            Self::Budget => f.write_str("the budget of a permission of the draft is not valid"),
            Self::Floor => f.write_str("a new budget starts at or before the replay floor of the store"),
            Self::Unit => f.write_str("the unit of the cost is not the unit of each budget"),
            Self::Spent => f.write_str("the cost is over the rest of the budget in its window"),
            Self::Restored => f.write_str("the window of the budget started at or before the replay floor"),
            Self::Retired(primitive) => write!(f, "the authority retired {primitive:?}, an algorithm of the request"),
            Self::IssuerRetired => f.write_str("the authority retired the issuer key of the credential"),
            Self::NotEnrolled => f.write_str("the store holds no identity of the agent"),
            Self::NoGrant => f.write_str("the agent has no grant"),
            Self::Principal => f.write_str("the evidence is not of the credential of an agent"),
            Self::Issuer => f.write_str("another authority issued the credential of the agent"),
            Self::Owner => f.write_str("the credential names another owner than the identity of the agent"),
            Self::Key => f.write_str("the key of the proof is not the current key of the agent"),
            Self::Holder => f.write_str("the proof does not fit the holder of the agent"),
            Self::Workload => f.write_str("the token of the run is not of the approved workload"),
            Self::Child => f.write_str("the grant of a child agent never changes"),
            Self::Revision => f.write_str("the credential names another revision than the current grant"),
            Self::Expired => f.write_str("the deadline of the grant passed"),
            Self::Audience => f.write_str("the grant does not name the audience"),
            Self::Permission => f.write_str("the grant does not name the action on the resource"),
            Self::Unsigned => f.write_str("a short secret does not serve the request, so the agent signs it"),
            Self::Secret => f.write_str("the text is no current short secret"),
            Self::Dit => f.write_str("this build on this CPU cannot encode the secret with data-independent timing"),
            Self::Limited => {
                f.write_str("the owner limits the action, and the path charges no cost or takes no approval")
            }
            Self::Policy => f.write_str("the grant binds another policy version"),
            Self::Undecided(cause) => cause.fmt(f),
            Self::Record => f.write_str("a grant record has no valid form"),
            Self::Lifetime => f.write_str("the lifetime is past the most or under one second"),
            Self::Granularity => f.write_str("the granularity is not a whole number of seconds, at least one"),
            Self::Malformed => f.write_str("the body is not a credential request"),
            Self::Credential(error) => write!(f, "the credential format refused: {error}"),
            Self::Time(error) => write!(f, "the time refused: {error}"),
            Self::HoldDeadline => f.write_str("the deadline of the hold is past the most, or it leaves no time"),
            Self::NoHold => f.write_str("the store holds no hold of the operation"),
            Self::Settled => f.write_str("the hold was settled the other way"),
            Self::Refusal => f.write_str("the refusal of the void names no reference, or one that is too long"),
            Self::Driver(error) => write!(f, "the commit driver refused: {error}"),
            Self::Transition(error) => write!(f, "the proposal refused: {error}"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;

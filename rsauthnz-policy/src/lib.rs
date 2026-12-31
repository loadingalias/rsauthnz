//! Policy as data: the authorization policy of an application as records of its store, with no compiled policy.
//!
//! The model is relationship-based access control with three records:
//!
//! - A **tuple** gives one principal one [`Relation`] to one resource, such as `owner` of `acme.doc:1`. It can have an
//!   end.
//! - A **link** gives one resource one relation to at most [`LINK_MAX`] other resources, such as its `parent`, its
//!   organization, or a group.
//! - A [`Rule`] gives an action to a path of relations: zero or more links from the resource of the request, then one
//!   tuple of its principal. A rule of no relation gives it to each person. A principal holds an action when one rule of
//!   the action holds. A decision takes the rule whose tuple ends last, and the first such rule in the order of the rules.
//!
//! [`Stored`] is the [`Policy`] of the rules of one policy version. [`Auth`] loads it from the
//! policy record ([`Builder::stored`](rsauthnz::auth::Builder::stored)), and loads it again after a rule change. It
//! holds no tuple: each decision reads the records of its paths from one store state, at most
//! [`STEPS_MAX`](authz::STEPS_MAX) reads of [`STEP_KEYS_MAX`](authz::STEP_KEYS_MAX) records, and a decision over a
//! bound refuses with [`Undecided::Bound`]. A scope and a commit depend on each record that
//! their decision read, so a removed tuple refuses at the next check, and a commit after the removal refuses.
//!
//! [`change`] commits a change. The rules guard their own changes: a change of a relation on a resource needs the action
//! [`Relation::guard`] there, and a rule change needs [`rules_action`] on the site
//! ([`invite_resource`](rsauthnz::auth::invite_resource)).
//!
//! No rule names a rule, so the rules have no cycle. A cycle of links ends at the length of its path.
//!
//! Each record is deterministic CBOR. The audit record of a change holds it, so a replay of the audit log gives the
//! policy at a past time:
//!
//! | Record | Key | Form |
//! | --- | --- | --- |
//! | Rules | [`store::policy_key`] | `["rsauthnz.policy.rules.3", [[action, [relation, …], user verified, phishing resistant, maximum age in seconds or null, approval, secret], …]]` |
//! | Tuple | [`Kind::Tuple`] and the SHA-256 digest of `["rsauthnz.policy.tuple.1", authority, resource, relation, principal]` | `["rsauthnz.policy.tuple.1", resource, relation, principal, end in seconds or null]` |
//! | Link | [`Kind::Tuple`] and the SHA-256 digest of `["rsauthnz.policy.link.1", authority, resource, relation]` | `["rsauthnz.policy.link.1", resource, relation, [resource, …]]` |
//!
//! This example stores the policy of the web example as data: an administrator of the site may invite a new account.
//!
//! ```
//! use core::time::Duration;
//!
//! use rsauthnz::auth::{self, Auth};
//! use rsauthnz::authz::{Requirements, Stated};
//! use rsauthnz::custody::{FileCustody, Isolation};
//! use rsauthnz::id::{Id, Principal};
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz_conformance::memory::{Memory, Schedule};
//! use rsauthnz_policy::{By, Change, Relation, Rule, Rules, Stored, Tuple, change};
//!
//! # fn ready<T>(future: impl Future<Output = T>) -> T {
//! #     let core::task::Poll::Ready(output) = core::pin::pin!(future).poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) else { unreachable!() };
//! #     output
//! # }
//! # let dir = std::env::temp_dir().join(format!("rsauthnz-policy-example-{}", std::process::id()));
//! # std::fs::create_dir(&dir)?;
//! // The clock of the host. A real host reads its system clock.
//! let clock = || Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
//! let custody = FileCustody::open(&dir, Isolation::User)?;
//! // The `Auth` loads its policy from the policy record of the store.
//! let site = Auth::builder("https://app.example", "Example").stored(Stored::load);
//! let auth = ready(site.build(Memory::new(Schedule::None), &custody, clock))?;
//!
//! // The rule: an administrator of the site may invite, within 5 minutes of a sign-in with user verification.
//! let admin = Relation::new("admin")?;
//! let rules = Rules::new(vec![Rule {
//!     action: auth::invite_action(),
//!     path: vec![admin.clone()],
//!     requires: Requirements {
//!         max_age: Duration::from_secs(300),
//!         ..Requirements::PASSKEY
//!     },
//!     secret: false,
//! }])?;
//! // The tuple: alice is an administrator of the site.
//! let alice = Principal::Human(Id::new("app.example", "alice")?);
//! let resource = auth::invite_resource();
//! let tuple = Tuple {
//!     resource: &resource,
//!     relation: &admin,
//!     principal: &alice,
//! };
//!
//! // The setup of the host commits the first rules and the first administrator. A repeat changes nothing.
//! let host = Principal::Workload(Id::new("app.example", "setup")?);
//! ready(change(&auth, By::Host(&host), Change::Rules(&rules)))?;
//! ready(change(&auth, By::Host(&host), Change::Tuple(tuple, None)))?;
//!
//! // The decision for an enforcement point that states a sign-in of alice with user verification.
//! let stated = Stated {
//!     user_verified: true,
//!     phishing_resistant: true,
//!     authenticated: Some(Duration::from_secs(1_800_000_000)),
//! };
//! assert!(ready(auth.evaluate(&alice, &auth::invite_action(), &resource, stated)).is_ok());
//! let bob = Principal::Human(Id::new("app.example", "bob")?);
//! assert!(ready(auth.evaluate(&bob, &auth::invite_action(), &resource, stated)).is_err());
//! # std::fs::remove_dir_all(&dir)?;
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;

use rsauthnz::auth::{self, Auth, Slot};
use rsauthnz::authz::{self, Checked, Permit, Policy, Records, Refusal, Request, Requirements, Step, Undecided};
use rsauthnz::cbor::{self, Value};
use rsauthnz::id::{Action, Authority, AuthorityVersion, Id, IdError, Principal, Resource};
use rsauthnz::limits::Limits;
use rsauthnz::store::driver::Plan;
use rsauthnz::store::journal::Role;
use rsauthnz::store::{self, Journal, Kind, Record, Store};
use rsauthnz::time::Reading;
use rsauthnz::transition::{Audit, Key, OperationId, Proposal};

/// The most relations of the path of a rule. Each relation is one read of a decision.
pub const PATH_MAX: usize = authz::STEPS_MAX;

/// The most resources of one link.
pub const LINK_MAX: usize = authz::STEP_KEYS_MAX;

/// The most rules of a policy.
pub const RULES_MAX: usize = 64;

/// The most record keys that one step of a decision derives. A step over it refuses with [`Undecided::Bound`].
pub const STEP_WORK_MAX: usize = 64;

/// The first item of the record form of the rules, of a tuple, and of a link.
const RULES: &str = "rsauthnz.policy.rules.3";
const TUPLE: &str = "rsauthnz.policy.tuple.1";
const LINK: &str = "rsauthnz.policy.link.1";

/// The cause of the panic of an encode of a form of this crate, which holds identifiers, numbers, and text only.
const TYPED: &str = "the form has no map and no simple value";

/// The action of a rule change: `rsauthnz.policy:rules.change`, on the resource
/// [`invite_resource`](rsauthnz::auth::invite_resource), which is the site.
///
/// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
#[must_use]
pub fn rules_action() -> Id<Action> {
    Id::new("rsauthnz.policy", "rules.change").expect("a valid identifier")
}

/// The name of a relation, such as `owner` or `parent`: a value of an identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relation(Id<Action>);

impl Relation {
    /// The relation with the name `name`.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`IdError::Value`] for a name that is no value of an identifier.
    pub fn new(name: &str) -> Result<Self, IdError> {
        Id::new("rsauthnz.relation", name).map(Self)
    }

    /// The name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.0.value()
    }

    /// The action that a principal needs on a resource to change this relation there: `rsauthnz.relation:` and the
    /// name. A rule gives it as each other action, such as to the path `owner`.
    #[must_use]
    pub const fn guard(&self) -> &Id<Action> {
        &self.0
    }
}

/// A rule: `action` on a resource holds for a principal that `path` reaches from the resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The action.
    pub action: Id<Action>,
    /// At most [`PATH_MAX`] relations: the relation of each link from the resource, then the relation of the tuple of
    /// the principal. With no relation, the action holds for each person on each resource, and for no workload.
    pub path: Vec<Relation>,
    /// The evidence that the action requires, and the approval that the operation of an agent needs.
    pub requires: Requirements,
    /// Whether a short secret of an agent serves the action too ([`Permit::secret`]).
    pub secret: bool,
}

/// The rules of one policy version, in their order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules(Vec<Rule>);

impl Rules {
    /// The rules `rules`.
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Undecided::Bound`] for more than [`RULES_MAX`] rules, or a path of more than [`PATH_MAX`] relations.
    pub fn new(rules: Vec<Rule>) -> Result<Self, Undecided> {
        let bounded = rules.len() <= RULES_MAX && rules.iter().all(|rule| rule.path.len() <= PATH_MAX);
        bounded.ok_or(Undecided::Bound)?;
        Ok(Self(rules))
    }

    /// The rules, in their order.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.0
    }

    /// The record form.
    fn form(&self) -> Result<Box<[u8]>, Refusal> {
        let rules = self.0.iter().map(|rule| {
            let age = rule.requires.max_age;
            Value::Array(vec![
                rule.action.to_cbor(),
                Value::Array(rule.path.iter().map(|relation| Value::Text(relation.name())).collect()),
                Value::Bool(rule.requires.user_verified),
                Value::Bool(rule.requires.phishing_resistant),
                if age == Duration::MAX {
                    Value::Null
                } else {
                    Value::Unsigned(age.as_secs())
                },
                Value::Bool(rule.requires.approval),
                Value::Bool(rule.secret),
            ])
        });
        form(vec![Value::Text(RULES), Value::Array(rules.collect())])
    }

    /// The rules of the record form `data`, or `None` for another form.
    fn parse(data: &[u8]) -> Option<Self> {
        let Value::Array(form) = cbor::decode(data, Limits::default()).ok()? else {
            return None;
        };
        let [Value::Text(RULES), Value::Array(rules)] = form.as_slice() else {
            return None;
        };
        let rules = rules.iter().map(|rule| {
            let Value::Array(rule) = rule else { return None };
            let [
                action,
                Value::Array(path),
                Value::Bool(user_verified),
                Value::Bool(phishing_resistant),
                age,
                Value::Bool(approval),
                Value::Bool(secret),
            ] = rule.as_slice()
            else {
                return None;
            };
            let path = path.iter().map(|name| match name {
                Value::Text(name) => Relation::new(name).ok(),
                _ => None,
            });
            Some(Rule {
                action: Id::from_cbor(action).ok()?,
                path: path.collect::<Option<_>>()?,
                requires: Requirements {
                    user_verified: *user_verified,
                    phishing_resistant: *phishing_resistant,
                    max_age: match age {
                        Value::Null => Duration::MAX,
                        Value::Unsigned(seconds) => Duration::from_secs(*seconds),
                        _ => return None,
                    },
                    approval: *approval,
                },
                secret: *secret,
            })
        });
        Self::new(rules.collect::<Option<_>>()?).ok()
    }
}

/// A tuple: `principal` has `relation` to `resource`.
#[derive(Clone, Copy, Debug)]
pub struct Tuple<'a> {
    /// The resource.
    pub resource: &'a Id<Resource>,
    /// The relation.
    pub relation: &'a Relation,
    /// The principal: a human or a workload. An agent has access only through the grant of its owner.
    pub principal: &'a Principal,
}

impl Tuple<'_> {
    /// The key of the record of the tuple under `authority`.
    fn key(&self, authority: &Id<Authority>) -> Key {
        let form = [
            Value::Text(TUPLE),
            authority.to_cbor(),
            self.resource.to_cbor(),
            Value::Text(self.relation.name()),
            self.principal.to_cbor(),
        ];
        Kind::Tuple.digest(&form).expect(TYPED)
    }
}

/// The record form of `items`, within the default limits, which each read of a record applies.
fn form(items: Vec<Value<'_>>) -> Result<Box<[u8]>, Refusal> {
    let form = cbor::encode(&Value::Array(items), Limits::default());
    Ok(form.map_err(|_| Undecided::Bound)?.into())
}

/// The key of the record of the link of `relation` from `resource` under `authority`.
fn link_key(authority: &Id<Authority>, resource: &Id<Resource>, relation: &Relation) -> Key {
    let form = [
        Value::Text(LINK),
        authority.to_cbor(),
        resource.to_cbor(),
        Value::Text(relation.name()),
    ];
    Kind::Tuple.digest(&form).expect(TYPED)
}

/// The resources of the record form `data` of a link, at most [`LINK_MAX`]: none for another form.
fn linked(data: &[u8]) -> Vec<Id<Resource>> {
    let Ok(Value::Array(form)) = cbor::decode(data, Limits::default()) else {
        return Vec::new();
    };
    let [Value::Text(LINK), _, _, Value::Array(to)] = form.as_slice() else {
        return Vec::new();
    };
    to.iter()
        .take(LINK_MAX)
        .filter_map(|resource| Id::from_cbor(resource).ok())
        .collect()
}

/// The stored policy of one policy version: the rules of the policy record of an authority.
#[derive(Debug)]
pub struct Stored {
    authority: Id<Authority>,
    version: AuthorityVersion,
    rules: Rules,
    /// The key of the policy record.
    record: Key,
    /// Whether a decision read another version of the policy record.
    superseded: AtomicBool,
}

impl Stored {
    /// The policy of the policy record `record` ([`store::policy_key`]), or `None` for a record of another form, such
    /// as the record of a compiled policy. Give this function to
    /// [`Builder::stored`](rsauthnz::auth::Builder::stored).
    ///
    /// Cost class: [`Parse`](rsauthnz::limits::Class::Parse). One decode of at most [`RULES_MAX`] rules.
    #[must_use]
    pub fn load(record: &Record) -> Option<Self> {
        let authority = record.version.owner().clone();
        Some(Self {
            rules: Rules::parse(&record.data)?,
            record: store::policy_key(&authority),
            authority,
            version: record.version.clone(),
            superseded: AtomicBool::new(false),
        })
    }

    /// The rules.
    #[must_use]
    pub const fn rules(&self) -> &Rules {
        &self.rules
    }

    /// The latest end of a known tuple that gives the principal of `request` the path of `rule`, or `None` when no
    /// known tuple gives it. A tuple with no end, and a rule of no relation for a person, end at `Duration::MAX`.
    fn holds(&self, rule: &Rule, request: &Request<'_>, walk: &mut Walk<'_>) -> Option<Duration> {
        let Some((last, links)) = rule.path.split_last() else {
            return matches!(request.principal, Principal::Human(_)).then_some(Duration::MAX);
        };
        let mut reached = vec![request.resource.clone()];
        for relation in links {
            let mut next = Vec::new();
            for resource in &reached {
                if let Some(Some(record)) = walk.get(|| link_key(&self.authority, resource, relation)) {
                    next.extend(linked(&record.data));
                }
            }
            reached = next;
        }
        let ends = reached.iter().filter_map(|resource| {
            let tuple = Tuple {
                resource,
                relation: last,
                principal: request.principal,
            };
            Some(walk.get(|| tuple.key(&self.authority))??.end.unwrap_or(Duration::MAX))
        });
        ends.max()
    }
}

/// The records of a decision so far, and the keys that its next step needs.
struct Walk<'a> {
    records: Records<'a>,
    need: Vec<Key>,
    /// The keys that the step can still derive.
    work: usize,
}

impl<'a> Walk<'a> {
    /// The record of the key that `key` derives: `None` for a key that no earlier step read, which the next step
    /// then needs, and for a key over the work bound.
    fn get(&mut self, key: impl FnOnce() -> Key) -> Option<Option<&'a Record>> {
        self.work = self.work.checked_sub(1)?;
        let key = key();
        let found = self.records.get(&key);
        if found.is_none() && !self.need.contains(&key) {
            self.need.push(key);
        }
        found
    }
}

impl Policy for Stored {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    /// The first step names the policy record and the records of the first relation of each rule of the action. A later
    /// step follows the links that the records give. The decision is the rule whose tuple ends last, and the first such
    /// rule, so a tuple that ended and that expiry did not remove yet hides no rule that holds.
    fn step(&self, request: &Request<'_>, records: Records<'_>) -> Step {
        let mut walk = Walk {
            records,
            need: Vec::new(),
            work: STEP_WORK_MAX + 1,
        };
        // The rules of another policy version decide nothing.
        if let Some(record) = walk.get(|| self.record.clone())
            && record.map(|record| &record.version) != Some(&self.version)
        {
            self.superseded.store(true, Ordering::Relaxed);
            return Step::Decide(None);
        }
        let mut held: Option<(Duration, &Rule)> = None;
        for rule in self.rules.0.iter().filter(|rule| rule.action == *request.action) {
            let expires = self.holds(rule, request, &mut walk);
            if walk.work == 0 {
                // A step with no key refuses with `Undecided::Bound`.
                return Step::Read(Vec::new());
            }
            if let Some(expires) = expires
                && held.is_none_or(|(end, _)| expires > end)
            {
                held = Some((expires, rule));
            }
            // No later rule ends after a rule with no end, and no later rule adds a key to a full step.
            let last = walk.need.is_empty() && held.is_some_and(|(end, _)| end == Duration::MAX);
            if last || walk.need.len() >= authz::STEP_KEYS_MAX {
                break;
            }
        }
        if !walk.need.is_empty() {
            walk.need.truncate(authz::STEP_KEYS_MAX);
            return Step::Read(walk.need);
        }
        Step::Decide(held.map(|(expires, rule)| Permit {
            requires: rule.requires,
            expires,
            secret: rule.secret,
            ..request.permit(&self.version)
        }))
    }

    fn superseded(&self) -> bool {
        self.superseded.load(Ordering::Relaxed)
    }
}

/// Who makes a change.
#[derive(Clone, Copy, Debug)]
pub enum By<'a> {
    /// The host itself, such as the setup of the first rules, or the console of an operator. The audit names this
    /// principal as the actor.
    Host(&'a Principal),
    /// The principal of a scope of the guard action of the change on its resource: [`rules_action`] on the site for the
    /// rules, and [`Relation::guard`] on the resource of a tuple or a link.
    Scope(&'a Checked),
}

/// A change of the policy.
#[derive(Clone, Copy, Debug)]
pub enum Change<'a> {
    /// The rules, at a new policy version. Each scope and each grant of the earlier version then refuses.
    Rules(&'a Rules),
    /// The tuple, until the end, as the time since the Unix epoch, or with no end.
    Tuple(Tuple<'a>, Option<Duration>),
    /// The removal of the tuple.
    Remove(Tuple<'a>),
    /// The link: `from` has `relation` to each resource of `to`, at most [`LINK_MAX`]. No resource removes the link.
    Link {
        /// The resource of the link.
        from: &'a Id<Resource>,
        /// The relation.
        relation: &'a Relation,
        /// The resources that the link names.
        to: &'a [Id<Resource>],
    },
}

/// Commits `change` by `by` on `auth`. A change that the store already holds commits nothing, so a repeat is safe, such as
/// the setup of the first rules at each start of the host.
///
/// Cost class: [`Mutate`](rsauthnz::limits::Class::Mutate). One read of two keys, and at most one commit.
///
/// # Errors
///
/// The errors of [`Auth::slot`], [`propose`], and [`Slot::commit`]. If a record that the check of [`By::Scope`] read
/// changed after the check, the recovery is [`Restart`](rsauthnz::transition::Recovery::Restart): check again.
pub async fn change<S: Store + Journal + Clone>(
    auth: &Auth<S>,
    by: By<'_>,
    change: Change<'_>,
) -> Result<(), auth::Error<<S as Store>::Error>> {
    let mut slot = auth.slot().await?;
    let (now, operation) = (auth.now(), OperationId::random(slot.parts().2));
    if let Some((proposal, plan)) = propose(auth, &mut slot, by, change, operation, now).await? {
        slot.commit(proposal, plan, now).await?;
    }
    Ok(())
}

/// The proposal of `change` by `by` as the operation `operation` at `now`, and its plan, or `None` for a change that the
/// store already holds. Add the writes of the application to it, and commit it with [`Slot::commit`]. [`change`] does
/// both steps for a change alone.
///
/// The commit writes the record at its next version, with the audit of the change. A rule change is an anchor of the
/// authority, so a restore keeps the current rules. A removed or replaced tuple or link enters the restore journal, so
/// no restore brings it back.
///
/// Cost class: [`Verify`](rsauthnz::limits::Class::Verify). One read of two keys.
///
/// # Errors
///
/// [`auth::Error::Authorization`] with [`Refusal::Agent`] for a tuple of an agent, with [`Refusal::Scope`] for a scope of
/// another action or resource than the guard of the change, and with [`Undecided::Bound`] for a link of more than
/// [`LINK_MAX`] resources or a record form over the default limits. [`auth::Error::Store`] if the read fails, and
/// [`auth::Error::Driver`] and [`auth::Error::Transition`] for the proposal.
pub async fn propose<S: Store + Journal + Clone>(
    auth: &Auth<S>,
    slot: &mut Slot<'_, S>,
    by: By<'_>,
    change: Change<'_>,
    operation: OperationId,
    now: Reading,
) -> Result<Option<(Proposal, Plan)>, auth::Error<<S as Store>::Error>> {
    let authority = auth.authority();
    // The key of the record, the resource and the action of the guard, and the record form and its end, or no form for a
    // removal.
    let (key, resource, action, data, end) = match change {
        Change::Rules(rules) => (
            store::policy_key(authority),
            auth::invite_resource(),
            rules_action(),
            Some(rules.form()?),
            None,
        ),
        Change::Tuple(tuple, end) => {
            (!matches!(tuple.principal, Principal::Agent(_))).ok_or(Refusal::Agent)?;
            let form = form(vec![
                Value::Text(TUPLE),
                tuple.resource.to_cbor(),
                Value::Text(tuple.relation.name()),
                tuple.principal.to_cbor(),
                end.map_or(Value::Null, |end| Value::Unsigned(end.as_secs())),
            ])?;
            let guard = tuple.relation.guard().clone();
            (tuple.key(authority), tuple.resource.clone(), guard, Some(form), end)
        }
        Change::Remove(tuple) => {
            let guard = tuple.relation.guard().clone();
            (tuple.key(authority), tuple.resource.clone(), guard, None, None)
        }
        Change::Link { from, relation, to } => {
            (to.len() <= LINK_MAX).ok_or(Refusal::Undecided(Undecided::Bound))?;
            let form = form(vec![
                Value::Text(LINK),
                from.to_cbor(),
                Value::Text(relation.name()),
                Value::Array(to.iter().map(Id::to_cbor).collect()),
            ])?;
            let (key, guard) = (link_key(authority, from, relation), relation.guard().clone());
            (key, from.clone(), guard, (!to.is_empty()).then_some(form), None)
        }
    };
    let actor = match by {
        By::Host(principal) => principal.clone(),
        By::Scope(scope) => {
            let permit = scope.permit();
            (permit.action == action && permit.resource == resource).ok_or(Refusal::Scope)?;
            permit.principal.clone()
        }
    };
    let (store, driver, _) = slot.parts();
    let ended = store::ended_key(&key);
    let read = store.read_keys([&key, &ended]);
    let [record, dead] = read.await.map_err(auth::Error::Store)?;
    let held = record.as_ref().map(|record| (&record.data, record.end));
    if held == data.as_ref().map(|data| (data, end)) {
        return Ok(None);
    }
    // A new record of a key gets a version after the dead version of the key.
    if let Some(dead) = &dead {
        driver.observe(&dead.version);
    }
    let audit = Audit {
        actor,
        action,
        time: now,
    };
    let request = Value::Array(vec![
        Value::Bytes(key.as_bytes()),
        data.as_deref().map_or(Value::Null, Value::Bytes),
    ]);
    let mut proposal = Proposal::new(operation, audit, &request, auth.limits())?;
    if let By::Scope(scope) = by {
        scope.gate(&mut proposal)?;
    }
    let mut plan = Plan::default();
    let previous = record.as_ref().map(|record| &record.version);
    if let Some(data) = data {
        let version = driver.allocate_after(previous)?;
        plan.replaced.extend(previous.map(|_| key.clone()));
        proposal.write(key.clone(), previous, version.version(authority.clone()), end, data)?;
    } else {
        let previous = previous.expect("the store holds the record that the change removes");
        proposal.end(key.clone(), previous.clone())?;
    }
    if let Change::Rules(_) = change {
        plan.anchors.push((key, Role::Authority(authority.clone())));
    }
    Ok(Some((proposal, plan)))
}

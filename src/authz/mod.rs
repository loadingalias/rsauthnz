//! Authorization: the trusted policy of the application, and the check that binds its decision to one request.
//!
//! The application owns the meaning of its policy. [`Policy::resolve`] resolves the exact action on the exact
//! resource for one principal. It gives a [`Permit`]: the evidence that the operation requires, the end of the
//! permit, and the policy version of the decision. The library runs no policy text. [`check`] binds the permit to
//! the evidence of the caller and to the request, and gives a [`Checked`] scope. The operation calls
//! [`Checked::enforce`] where it acts.
//!
//! Only the principal, the action, and the resource of a [`Request`] reach the policy. A request flag, a string
//! prefix, a role label, an external group, or a claim of the caller is not evidence, and a request has no field
//! for one.
//!
//! ```
//! use core::time::Duration;
//!
//! use rsauthnz::authz::{self, Permit, Policy, Request};
//! use rsauthnz::evidence::Evidence;
//! use rsauthnz::id::{Action, AuthorityVersion, Id, Resource};
//! use rsauthnz::time::Reading;
//!
//! /// The policy of the application: each principal can do one action on one resource until its end.
//! struct OneAction {
//!     version: AuthorityVersion,
//!     action: Id<Action>,
//!     resource: Id<Resource>,
//!     expires: Duration,
//! }
//!
//! impl Policy for OneAction {
//!     fn version(&self) -> &AuthorityVersion {
//!         &self.version
//!     }
//!
//!     fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
//!         let permitted = *request.action == self.action && *request.resource == self.resource;
//!         permitted.then(|| Permit {
//!             expires: self.expires,
//!             ..request.permit(&self.version)
//!         })
//!     }
//! }
//!
//! /// A request on a resource server: one check gives the scope that the operation enforces.
//! fn read_repo(evidence: &Evidence, policy: &OneAction, now: Reading) -> Result<(), Box<dyn core::error::Error>> {
//!     let action = Id::new("acme.repo", "repo.read")?;
//!     let resource = Id::new("acme.repo", "repo:x")?;
//!     let scope = authz::check(evidence, &action, &resource, policy, now)?;
//!     // Where the operation reads the repository:
//!     scope.enforce(&action, &resource, policy, now)?;
//!     Ok(())
//! }
//! ```
//!
//! An agent has access only through the grant of its human owner ([`crate::grant`]), so [`check`] refuses the evidence
//! of an agent. [`check_agent`] checks the request of an agent: its credential must name its owner and the current
//! revision of its grant, and the policy must permit the owner the action on the resource now. It gives a [`Granted`]
//! scope. The operation calls [`Granted::enforce`] at each use, for example before each chunk of a streamed response,
//! so a revocation stops the work at its next use. An operation that commits takes its proposal from
//! [`Granted::propose`], whose audit names the agent and its owner as separate fields.
//!
//! This example streams a repository to an agent. The host gives a reading of the clock for each use.
//!
//! ```
//! use rsauthnz::authz::{self, Policy};
//! use rsauthnz::evidence::Evidence;
//! use rsauthnz::grant::{Failure, Grants};
//! use rsauthnz::id::{Action, Id, Resource};
//! use rsauthnz::store::Store;
//! use rsauthnz::time::Reading;
//!
//! /// A streamed read by an agent: one check, then one use of the scope before each chunk. A revocation, a change of
//! /// the grant, or a rotation of the key stops the stream at its next chunk.
//! async fn stream_repo<S: Store>(
//!     grants: &Grants,
//!     store: &mut S,
//!     evidence: &Evidence,
//!     (action, resource): (&Id<Action>, &Id<Resource>),
//!     policy: &(impl Policy + ?Sized),
//!     mut now: impl FnMut() -> Reading,
//!     chunks: &[&[u8]],
//!     mut send: impl FnMut(&[u8]),
//! ) -> Result<(), Failure<S::Error>> {
//!     let scope = authz::check_agent(grants, store, evidence, &[(action, resource)], policy, now()).await?;
//!     for chunk in chunks {
//!         scope.enforce(store, action, resource, policy, now()).await?;
//!         send(chunk);
//!     }
//!     Ok(())
//! }
//! ```
//!
//! A policy that decides from records of the store, such as relation tuples, implements [`Policy::step`]. Each step
//! names the keys of the records that it needs ([`Step::Read`]), and the check reads them with each earlier key from one
//! store state. The last step decides ([`Step::Decide`]). [`check_stored`] runs the steps for a person, and
//! [`check_agent`] joins the first step to its own read. Each use of the scope and each commit of it depends on each
//! record that the decision read.
//!
//! ```
//! use core::time::Duration;
//!
//! use rsauthnz::authz::{self, Failure, Permit, Policy, Records, Request, Step};
//! use rsauthnz::evidence::Evidence;
//! use rsauthnz::id::{Action, AuthorityVersion, Id, Resource};
//! use rsauthnz::store::Store;
//! use rsauthnz::time::Reading;
//! use rsauthnz::transition::Key;
//!
//! /// A policy of relation tuples: a principal can do an action on a resource while the store holds the tuple record of
//! /// the request.
//! struct Tuples {
//!     version: AuthorityVersion,
//!     /// The key of the tuple record of a request, in the key form of the records of the policy.
//!     tuple: fn(&Request<'_>) -> Key,
//! }
//!
//! impl Policy for Tuples {
//!     fn version(&self) -> &AuthorityVersion {
//!         &self.version
//!     }
//!
//!     fn step(&self, request: &Request<'_>, records: Records<'_>) -> Step {
//!         let key = (self.tuple)(request);
//!         match records.get(&key) {
//!             // The first step names the tuple, and the check reads it.
//!             None => Step::Read(vec![key]),
//!             // The next step decides from the record, or from its absence.
//!             Some(record) => Step::Decide(record.map(|record| Permit {
//!                 expires: record.end.unwrap_or(Duration::MAX),
//!                 ..request.permit(&self.version)
//!             })),
//!         }
//!     }
//! }
//!
//! /// A read of a repository by a person: one check that reads the tuple, then one use that reads it again.
//! async fn read_repo<S: Store>(
//!     store: &mut S,
//!     evidence: &Evidence,
//!     (action, resource): (&Id<Action>, &Id<Resource>),
//!     policy: &Tuples,
//!     now: Reading,
//! ) -> Result<(), Failure<S::Error>> {
//!     let scope = authz::check_stored(store, evidence, action, resource, policy, now).await?;
//!     // Where the operation reads the repository, and before each later chunk:
//!     scope.enforce_stored(store, action, resource, policy, now).await?;
//!     Ok(())
//! }
//! ```

use core::fmt;
use core::time::Duration;

pub(crate) use self::agent::ancestors;
pub use self::agent::{Granted, PERMISSIONS_MAX, check_agent};
pub(crate) use self::step::{Decision, Reads, decide, decide_all, dependencies, unread};
pub use self::step::{Records, STEP_KEYS_MAX, STEPS_MAX, Step, Undecided};
use crate::evidence::Evidence;
use crate::id::{Action, AuthorityVersion, Id, Principal, Resource};
use crate::store::Store;
use crate::time::{Reading, TimeError};
use crate::transition::{self, Cause, Dependency, Proposal, Recover, Recovery};

/// The failure of a check that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Refusal, E>;

/// The exact operation that a principal asks to do.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The principal that the evidence proved.
    pub principal: &'a Principal,
    /// The action.
    pub action: &'a Id<Action>,
    /// The resource.
    pub resource: &'a Id<Resource>,
}

/// The trusted policy of the application.
///
/// A compiled policy implements [`Self::resolve`]: one synchronous call that reads no record. A policy that decides from
/// records of the store, such as relation tuples, implements [`Self::step`] instead. The check calls only
/// [`Self::step`], and its default calls [`Self::resolve`].
pub trait Policy {
    /// The current version of the policy. A permit of another version is stale.
    fn version(&self) -> &AuthorityVersion;

    /// The permit of `request`, or `None` when the policy does not permit it. The permit names the principal, the
    /// action, and the resource of `request`. The default gives `None`, so a policy that implements neither method
    /// permits nothing.
    fn resolve(&self, _request: &Request<'_>) -> Option<Permit> {
        None
    }

    /// One step of the decision of `request`, from the records of the keys that the earlier steps named. The first step
    /// gets no record. A step gives the keys that it needs next ([`Step::Read`]), or the decision ([`Step::Decide`]).
    /// The check reads the keys of each step with each earlier key from one store state, so a later step can name other
    /// keys when an earlier record changed. Each scope and each commit of the decision depends on each record that the
    /// decision read, also an absent one. The policy does no I/O and holds no record. The default decides at the first
    /// step with [`Self::resolve`].
    ///
    /// [`STEPS_MAX`] and [`STEP_KEYS_MAX`] bound each decision, and a decision over them refuses with
    /// [`Undecided::Bound`] before the next read. A check with no store refuses a decision that needs a record with
    /// [`Undecided::Store`].
    fn step(&self, request: &Request<'_>, _records: Records<'_>) -> Step {
        Step::Decide(self.resolve(request))
    }

    /// Whether a decision of this policy read a later version of its own record, such as the rules of a stored policy
    /// after a rule change. The policy then permits nothing, and its holder loads it again
    /// ([`Builder::stored`](crate::auth::Builder::stored)). The default is `false`: a compiled policy has no record.
    fn superseded(&self) -> bool {
        false
    }
}

/// The decision of the policy for one request. The application makes it in [`Policy::resolve`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Permit {
    /// The principal of the request.
    pub principal: Principal,
    /// The action of the request.
    pub action: Id<Action>,
    /// The resource of the request.
    pub resource: Id<Resource>,
    /// The policy version of the decision.
    pub version: AuthorityVersion,
    /// The evidence that the operation requires.
    pub requires: Requirements,
    /// The end of the permit, as the time since the Unix epoch. The permit is not valid at this time and after it.
    pub expires: Duration,
    /// Whether a short secret of an agent serves the action too ([`Grants::secret`](crate::grant::Grants::secret)). A
    /// thief of the secret acts as the agent until its end, so permit it only for a client that cannot sign.
    pub secret: bool,
}

impl Permit {
    /// Whether the permit is of `request` and of the policy version `version`, and ends after `latest`.
    fn serves(&self, request: &Request<'_>, version: &AuthorityVersion, latest: Duration) -> bool {
        self.principal == *request.principal
            && self.action == *request.action
            && self.resource == *request.resource
            && self.version == *version
            && latest < self.expires
    }
}

/// What an operation requires: the evidence of a person, and the approval of the operation of an agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requirements {
    /// The authenticator verified its user.
    pub user_verified: bool,
    /// The proof binds the origin. A recovery never has it.
    pub phishing_resistant: bool,
    /// The most time from the authentication to each use of the scope.
    pub max_age: Duration,
    /// Each operation of an agent needs a one-use approval of its owner ([`crate::approval`]), also when the grant does
    /// not ask for it ([`grant::Approval::Required`](crate::grant::Approval::Required)). A person needs none.
    pub approval: bool,
}

impl Requirements {
    /// A phishing-resistant sign-in with user verification in the last 24 hours, such as with a passkey. The owner of an
    /// agent decides which of its operations need an approval.
    pub const PASSKEY: Self = Self {
        user_verified: true,
        phishing_resistant: true,
        max_age: Duration::from_secs(24 * 60 * 60),
        approval: false,
    };

    /// No requirement: the principal itself is enough, such as a workload, which verifies no user.
    pub const NONE: Self = Self {
        user_verified: false,
        phishing_resistant: false,
        max_age: Duration::MAX,
        approval: false,
    };
}

/// Checks that `policy` permits `action` on `resource` for the subject of `evidence` at the physical time `now`, and
/// gives the checked scope. The check reads no store, so it refuses a decision that needs a record: use
/// [`check_stored`] for a policy that reads records.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse). The check is a bounded comparison. The call of `policy` is
/// the cost of the application.
///
/// # Errors
///
/// [`Refusal::Agent`] for the evidence of an agent, which has access only through its grant ([`check_agent`]).
/// [`Refusal::Undecided`] with [`Undecided::Store`] if the decision needs a record. [`Refusal::Denied`] if the policy
/// gives no permit, and [`Refusal::Scope`] if the permit names another principal, action, or resource.
/// [`Refusal::Stale`] if the permit is not of the current policy version, [`Refusal::Requirements`] if the evidence does
/// not meet its requirements, and [`Refusal::Old`] if it is before its maximum age. [`Refusal::Expired`] if `now` permits
/// a time at or after the deadline, and [`Refusal::Time`] if `now` or the time of the evidence has no known bound. The
/// deadline is the earliest of the end of the permit, the end of the maximum age of the evidence, and the end of the
/// credential of the evidence ([`Evidence::expires`]).
pub fn check(
    evidence: &Evidence,
    action: &Id<Action>,
    resource: &Id<Resource>,
    policy: &(impl Policy + ?Sized),
    now: Reading,
) -> Result<Checked, Refusal> {
    let request = Request::of(evidence, action, resource)?;
    Checked::new(evidence, &request, step::unread(policy, &request)?, Reads::new(), now)
}

/// The check of [`check`] for a policy that reads records of the store ([`Policy::step`]). It reads the keys of each
/// step of the decision with each earlier key from one store state ([`Store::read_keys`]), so the whole decision comes
/// from one state. The scope keeps the version of each record that the decision read: each use of the scope
/// ([`Checked::enforce_stored`]) and each commit that it permits ([`Checked::gate`]) refuses after a change of one.
/// For a compiled policy, it reads nothing and gives the scope of [`check`].
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). One read for each step of the decision, at most
/// [`STEPS_MAX`], and the calls of `policy`.
///
/// # Errors
///
/// The refusals of [`check`], and [`Refusal::Undecided`] with [`Undecided::Bound`] for a decision over the bounds of
/// its steps. [`Failure::Store`](crate::store::Failure::Store) if a read fails.
pub async fn check_stored<S: Store>(
    store: &mut S,
    evidence: &Evidence,
    action: &Id<Action>,
    resource: &Id<Resource>,
    policy: &(impl Policy + ?Sized),
    now: Reading,
) -> Result<Checked, Failure<S::Error>> {
    let request = Request::of(evidence, action, resource)?;
    let (decision, reads) = step::decide(store, policy, &request).await?;
    Ok(Checked::new(evidence, &request, decision, reads, now)?)
}

/// The authentication of a principal as an enforcement point in another process states it ([`evaluate`]). The
/// enforcement point verified it, and the decision trusts it. The default states nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stated {
    /// The authenticator verified its user.
    pub user_verified: bool,
    /// The proof binds the origin.
    pub phishing_resistant: bool,
    /// The time of the authentication, as the time since the Unix epoch.
    pub authenticated: Option<Duration>,
}

impl Stated {
    /// The deadline of a scope of `permit` under this authentication at `now`: the earlier of the end of the permit and
    /// the end of its maximum age. With no time of the authentication, only a permit with no maximum age has one.
    fn deadline(self, permit: &Permit, now: Reading) -> Result<Duration, Refusal> {
        let requires = permit.requires;
        // A sum past the last representable time is no bound, so the end of the permit is the deadline.
        let aged = self.authenticated.and_then(|at| at.checked_add(requires.max_age));
        let aged = aged.unwrap_or(Duration::MAX);
        let met = (self.user_verified || !requires.user_verified)
            && (self.phishing_resistant || !requires.phishing_resistant);
        met.ok_or(Refusal::Requirements)?;
        let recent = (self.authenticated.is_some() || requires.max_age == Duration::MAX) && now.latest()? < aged;
        recent.ok_or(Refusal::Old)?;
        Ok(aged.min(permit.expires))
    }
}

/// The decision of [`check_stored`] for a decision point that holds no evidence, such as the evaluation endpoints of
/// AuthZEN: whether `policy` permits `request` at `now` under the authentication that the enforcement point states.
/// It gives no scope, so the enforcement point asks again at each use.
///
/// Cost class: [`Verify`](crate::limits::Class::Verify). As for [`check_stored`].
///
/// # Errors
///
/// The refusals of [`check_stored`]: [`Refusal::Agent`] for an agent, which has access only through its grant.
/// [`Failure::Store`](crate::store::Failure::Store) if a read fails.
pub async fn evaluate<S: Store>(
    store: &mut S,
    request: &Request<'_>,
    stated: Stated,
    policy: &(impl Policy + ?Sized),
    now: Reading,
) -> Result<(), Failure<S::Error>> {
    if let Principal::Agent(_) = request.principal {
        return Err(Refusal::Agent.into());
    }
    let (decision, _) = step::decide(store, policy, request).await?;
    let version = decision.version;
    let (permit, deadline) = permitted(request, decision.permit, stated, now)?;
    Ok(current(&permit.version, version, deadline, now)?)
}

/// The permit of a decision for `request`, and its deadline under `stated` at `now`.
fn permitted(
    request: &Request<'_>,
    permit: Option<Permit>,
    stated: Stated,
    now: Reading,
) -> Result<(Permit, Duration), Refusal> {
    let permit = permit.ok_or(Refusal::Denied)?;
    let scope = (&permit.principal, &permit.action, &permit.resource);
    if scope != (request.principal, request.action, request.resource) {
        return Err(Refusal::Scope);
    }
    let deadline = stated.deadline(&permit, now)?;
    Ok((permit, deadline))
}

/// Checks that a permit of the version `permit` is of the policy version `version`, and that `now` is before
/// `deadline`.
fn current(
    permit: &AuthorityVersion,
    version: &AuthorityVersion,
    deadline: Duration,
    now: Reading,
) -> Result<(), Refusal> {
    if permit != version {
        return Err(Refusal::Stale);
    }
    if now.latest()? >= deadline {
        return Err(Refusal::Expired);
    }
    Ok(())
}

impl<'a> Request<'a> {
    /// The request of the subject of `evidence`, which must not be an agent.
    const fn of(evidence: &'a Evidence, action: &'a Id<Action>, resource: &'a Id<Resource>) -> Result<Self, Refusal> {
        if let Principal::Agent(_) = evidence.subject() {
            return Err(Refusal::Agent);
        }
        Ok(Self {
            principal: evidence.subject(),
            action,
            resource,
        })
    }

    /// The permit of this request under the policy version `version`. It has no end, it requires
    /// [`Requirements::PASSKEY`], and no short secret serves it. For another rule, change its field:
    /// `Permit { expires, ..request.permit(version) }`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn permit(&self, version: &AuthorityVersion) -> Permit {
        Permit {
            principal: self.principal.clone(),
            action: self.action.clone(),
            resource: self.resource.clone(),
            version: version.clone(),
            requires: Requirements::PASSKEY,
            expires: Duration::MAX,
            secret: false,
        }
    }
}

/// A scope that [`check`] or [`check_stored`] gave: the evidence, the permit of the policy, the deadline, and each
/// record that the decision read. The operation enforces it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    evidence: Evidence,
    permit: Permit,
    deadline: Duration,
    reads: Reads,
}

impl Checked {
    /// The scope of `decision`, which read `reads`, for `request` of the subject of `evidence` at `now`.
    fn new(
        evidence: &Evidence,
        request: &Request<'_>,
        decision: Decision<'_>,
        reads: Reads,
        now: Reading,
    ) -> Result<Self, Refusal> {
        let stated = Stated {
            user_verified: evidence.user_verified(),
            phishing_resistant: evidence.phishing_resistant(),
            authenticated: Some(evidence.time().earliest()?),
        };
        let (permit, deadline) = permitted(request, decision.permit, stated, now)?;
        // The evidence of a credential gives no authority after the credential ends.
        let deadline = evidence.expires().map_or(deadline, |end| end.min(deadline));
        let checked = Self {
            evidence: evidence.clone(),
            permit,
            deadline,
            reads,
        };
        current(&checked.permit.version, decision.version, deadline, now)?;
        Ok(checked)
    }

    /// Checks that the operation does `action` on `resource`, that `policy` is still at the version of the permit,
    /// and that `now` is before the deadline. It reads no store, so it refuses a scope whose decision read a record:
    /// use [`Self::enforce_stored`] for it.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Refusal::Scope`] for another action or resource, [`Refusal::Stale`] for another policy version,
    /// [`Refusal::Expired`] if `now` permits a time at or after the deadline, and [`Refusal::Time`] if `now` has no
    /// known bound. [`Refusal::Undecided`] with [`Undecided::Store`] for a scope whose decision read a record.
    pub fn enforce(
        &self,
        action: &Id<Action>,
        resource: &Id<Resource>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
    ) -> Result<(), Refusal> {
        self.reads.is_empty().ok_or(Refusal::Undecided(Undecided::Store))?;
        self.unchanged(action, resource, policy, now)
    }

    /// The use of [`Self::enforce`] for each scope, also of a decision that read records: it reads each of these
    /// records again from one store state, and refuses when one changed. Call it at each use, for example before each
    /// chunk of a streamed response. For a scope that read no record, it reads nothing.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most one read.
    ///
    /// # Errors
    ///
    /// The refusals of [`Self::enforce`] but [`Undecided::Store`], and [`Refusal::Stale`] after a change of a record
    /// that the decision read: check again. [`Failure::Store`](crate::store::Failure::Store) if the read fails.
    pub async fn enforce_stored<S: Store>(
        &self,
        store: &mut S,
        action: &Id<Action>,
        resource: &Id<Resource>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
    ) -> Result<(), Failure<S::Error>> {
        self.unchanged(action, resource, policy, now)?;
        let ([], held) = step::reread(store, [], &self.reads).await.map_err(Failure::Store)?;
        Ok(held.ok_or(Refusal::Stale)?)
    }

    /// Adds to `proposal` the reads of the scope: the policy version of the permit and each record that the decision
    /// read, at its version or absent. The commit then refuses after a relevant policy change or after a change of one
    /// of these records, and at or after the deadline of the scope ([`Proposal::until`]).
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`transition::Error`] if the reads pass the limits of the proposal, or the proposal read a record at another
    /// version.
    pub fn gate(&self, proposal: &mut Proposal) -> Result<(), transition::Error> {
        proposal.read(Dependency::Policy(self.permit.version.clone()))?;
        step::dependencies(&self.reads).try_for_each(|read| proposal.read(read))?;
        proposal.until(self.deadline);
        Ok(())
    }

    /// The checks of [`Self::enforce`] that read no record.
    fn unchanged(
        &self,
        action: &Id<Action>,
        resource: &Id<Resource>,
        policy: &(impl Policy + ?Sized),
        now: Reading,
    ) -> Result<(), Refusal> {
        if *action != self.permit.action || *resource != self.permit.resource {
            return Err(Refusal::Scope);
        }
        current(&self.permit.version, policy.version(), self.deadline, now)
    }

    /// The evidence of the caller.
    #[must_use]
    pub const fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// The permit of the policy: the principal, the action, the resource, the policy version, and the requirements.
    #[must_use]
    pub const fn permit(&self) -> &Permit {
        &self.permit
    }

    /// The deadline: the earliest of the end of the permit, the end of the maximum age of the evidence, and the end of
    /// the credential of the evidence. The scope is not valid at this time and after it. A transition that the scope
    /// permits carries it as its deadline ([`Self::gate`]), so its commit refuses after it.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }
}

/// The cause of a refused authorization. For each refusal, the recovery is to refuse the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The evidence is of an agent. An agent has access only through the grant of its owner: check its request with
    /// [`check_agent`].
    Agent,
    /// The policy does not permit the request.
    Denied,
    /// The permit or the operation names another principal, action, or resource than the scope.
    Scope,
    /// The permit is not of the current policy version, or a record that its decision read changed. Check again.
    Stale,
    /// The check cannot finish the decision of the policy.
    Undecided(Undecided),
    /// The evidence has no user verification or no phishing resistance, and the permit requires it. Sign in with a passkey.
    Requirements,
    /// The authentication is before the maximum age of the permit, or its time is not known. Authenticate again.
    Old,
    /// The reading permits a time at or after the deadline.
    Expired,
    /// A reading has no known bound, or a bound passes the representable times.
    Time(TimeError),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agent => f.write_str("the evidence is of an agent, which has access only through its grant"),
            Self::Denied => f.write_str("the policy does not permit the request"),
            Self::Scope => f.write_str("the operation is not in the scope"),
            Self::Stale => f.write_str("the permit is not of the current policy version or records"),
            Self::Undecided(cause) => cause.fmt(f),
            Self::Requirements => f.write_str("the evidence does not meet the requirements of the permit"),
            Self::Old => f.write_str("the authentication is before the maximum age of the permit"),
            Self::Expired => f.write_str("the scope has expired"),
            Self::Time(error) => write!(f, "the time reading cannot bound the check: {error}"),
        }
    }
}

impl core::error::Error for Refusal {}

impl Recover for Refusal {
    /// The recovery of the caller: verify the user again after [`Refusal::Requirements`] and [`Refusal::Old`], and start
    /// again after [`Refusal::Stale`]. Refuse each other request.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Requirements | Self::Old => Recovery::Verify,
            Self::Stale => Recovery::Restart,
            _ => Recovery::Refuse,
        }
    }

    fn cause(&self) -> Option<Cause> {
        match self {
            Self::Requirements => Some(Cause::PasskeyRequired),
            Self::Expired => Some(Cause::GrantEnded),
            _ => None,
        }
    }
}

crate::store::converts!(Refusal: Time(TimeError), Undecided(Undecided));

mod agent;
mod step;
#[cfg(test)]
mod tests;

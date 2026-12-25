# Authorize an operation

The application owns the meaning of its policy. rsauthnz binds the decision of that policy to the evidence of the
caller and to one exact request. It gives a checked scope, and the operation enforces it where it acts. A valid
signature or an authentication alone gives no permission.

A passkey sign-in ([Register a passkey and sign in](passkeys.md#sign-in)) and a workload proof ([Issue and manage
workload credentials](workload.md)) give `Evidence`. An agent has access only through the grant of its human owner, so
its request has its own check ([Check the request of an agent](#check-the-request-of-an-agent)). The examples on this
page compile, but they do not run a check: they have no verifier input.

## Implement the policy

Implement `rsauthnz::authz::Policy` for the policy of the application. A policy has one of two forms:

- A **compiled policy** decides in Rust from the request alone. It implements `version()` and `resolve(&Request)`.
  The check calls it once and reads no record.
- A **stored policy** decides from records of the store, such as relation tuples. It implements `version()` and
  `step(&Request, Records)` ([Decide from records of the store](#decide-from-records-of-the-store)). The crate
  `rsauthnz-policy` is one ([Store the policy as data](policy.md)).

`version()` gives the current policy version, an `AuthorityVersion`. A permit of another version is stale.
`resolve(&Request)` gives the `Permit` of the request, or `None` when the policy does not permit it. The default of
`resolve` gives `None`, so a policy that implements neither `resolve` nor `step` permits nothing.

A `Request` has three fields: the `principal` that the evidence proved, the `action`, and the `resource`. Only these
reach the policy. A request flag, a string prefix, a role label, an external group, or a claim of the caller is not
evidence, and a request has no field for one. rsauthnz runs no policy text.

A `Permit` names the decision:

| Field | Rule |
| --- | --- |
| `principal`, `action`, `resource` | The request that the permit resolves. The check refuses a permit for another request |
| `version` | The policy version of the decision. It must be the current version |
| `requires` | `Requirements`: `user_verified`, `phishing_resistant`, and `max_age`, the most time from the authentication to each use |
| `expires` | The end of the permit, as the time since the Unix epoch |

## Check and enforce

This example is also the first example of the `rsauthnz::authz` module documentation. One check gives the scope that
the operation uses.

```rust
use core::time::Duration;

use rsauthnz::authz::{self, Permit, Policy, Request, Requirements};
use rsauthnz::evidence::Evidence;
use rsauthnz::id::{Action, AuthorityVersion, Id, Resource};
use rsauthnz::time::Reading;

/// The policy of the application: each principal can do one action on one resource until its end.
struct OneAction {
    version: AuthorityVersion,
    action: Id<Action>,
    resource: Id<Resource>,
    expires: Duration,
}

impl Policy for OneAction {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
        let permitted = *request.action == self.action && *request.resource == self.resource;
        permitted.then(|| Permit {
            principal: request.principal.clone(),
            action: request.action.clone(),
            resource: request.resource.clone(),
            version: self.version.clone(),
            requires: Requirements {
                user_verified: true,
                phishing_resistant: true,
                max_age: Duration::from_secs(300),
            },
            expires: self.expires,
        })
    }
}

/// A request on a resource server: one check gives the scope that the operation enforces.
fn read_repo(evidence: &Evidence, policy: &OneAction, now: Reading) -> Result<(), Box<dyn core::error::Error>> {
    let action = Id::new("acme.repo", "repo.read")?;
    let resource = Id::new("acme.repo", "repo:x")?;
    let scope = authz::check(evidence, &action, &resource, policy, now)?;
    // Where the operation reads the repository:
    scope.enforce(&action, &resource, policy, now)?;
    Ok(())
}
```

`authz::check(evidence, action, resource, policy, now)` gives a `Checked` scope. It refuses with an
`authz::Refusal`:

| Refusal | Cause |
| --- | --- |
| `Agent` | The evidence is of an agent. Check its request with `authz::check_agent` |
| `Denied` | The policy gives no permit |
| `Scope` | The permit names another principal, action, or resource. A human and a workload with the same raw identifier are different principals |
| `Stale` | The permit is not of the current policy version, or a record that its decision read changed. Check again |
| `Undecided(Undecided)` | The check cannot finish the decision: `Store` for a decision that needs a record and a check that reads no store, and `Bound` for a decision over its bounds |
| `Requirements` | The evidence does not meet `requires`. A recovery is never phishing resistant |
| `Expired` | `now` permits a time at or after the deadline |
| `Time(TimeError)` | `now` or the time of the evidence has no known bound |

The deadline is the earliest of `expires`, the end of `max_age`, and the end of the credential of the evidence
(`evidence.expires()`). For a credential of a previous issuer key, that end is also no later than the end of that
key. The age starts at the earliest time that the evidence permits. Thus evidence of a credential gives no authority
after the credential ends, also when `max_age` permits an older authentication.

A transition that a check permits calls `checked.gate(&mut proposal)`. The commit then reads the policy version of the
permit and each record that the decision read, and it carries the deadline of the scope. The commit driver reads a
fresh clock just before the commit, and it refuses the commit at or after the deadline with
`transition::Error::Expired` ([Make a transition](transitions.md#deadlines)).

Call `Checked::enforce(action, resource, policy, now)` where the operation acts. It refuses another action or
resource with `Scope`. It refuses with `Stale` if the policy version changed after the check, and with `Expired`
after the deadline. `Checked` also gives the evidence, the permit, and the deadline.

`check` and `enforce` read no store. They are in the `Parse` cost class. Each call of the policy is the cost of the
application. See [Admit rsauthnz work](admission.md).

## Decide from records of the store

A stored policy gives its decision in steps. Each step names the keys of the records that it needs, and the check
reads them. The policy does no I/O and holds no record, so it runs in each host, also in the portable core.

`step(request, records)` gives one `Step`:

| Step | Meaning |
| --- | --- |
| `Step::Read(keys)` | The decision needs these records: 1 to `STEP_KEYS_MAX` (4) keys that no earlier step named |
| `Step::Decide(permit)` | The decision: the `Permit`, or `None` when the policy does not permit the request |

The first step gets no record. `records.get(&key)` gives `None` for a key that no earlier step named, `Some(None)`
for an absent record, and `Some(Some(record))` for a record. Each step reads its keys with each earlier key from one
store state (`Store::read_keys`), so the whole decision comes from one state. When an earlier record changed, the next
step can name other keys. A decision has at most `STEPS_MAX` (4) steps that read.

This example is the third example of the `rsauthnz::authz` module documentation:

```rust
use core::time::Duration;

use rsauthnz::authz::{self, Failure, Permit, Policy, Records, Request, Requirements, Step};
use rsauthnz::evidence::Evidence;
use rsauthnz::id::{Action, AuthorityVersion, Id, Resource};
use rsauthnz::store::Store;
use rsauthnz::time::Reading;
use rsauthnz::transition::Key;

/// A policy of relation tuples: a principal can do an action on a resource while the store holds the tuple record of
/// the request.
struct Tuples {
    version: AuthorityVersion,
    /// The key of the tuple record of a request, in the key form of the records of the policy.
    tuple: fn(&Request<'_>) -> Key,
}

impl Policy for Tuples {
    fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    fn step(&self, request: &Request<'_>, records: Records<'_>) -> Step {
        let key = (self.tuple)(request);
        match records.get(&key) {
            // The first step names the tuple, and the check reads it.
            None => Step::Read(vec![key]),
            // The next step decides from the record, or from its absence.
            Some(record) => Step::Decide(record.map(|record| Permit {
                principal: request.principal.clone(),
                action: request.action.clone(),
                resource: request.resource.clone(),
                version: self.version.clone(),
                requires: Requirements {
                    user_verified: true,
                    phishing_resistant: true,
                    max_age: Duration::from_secs(300),
                },
                expires: record.end.unwrap_or(Duration::MAX),
            })),
        }
    }
}

/// A read of a repository by a person: one check that reads the tuple, then one use that reads it again.
async fn read_repo<S: Store>(
    store: &mut S,
    evidence: &Evidence,
    (action, resource): (&Id<Action>, &Id<Resource>),
    policy: &Tuples,
    now: Reading,
) -> Result<(), Failure<S::Error>> {
    let scope = authz::check_stored(store, evidence, action, resource, policy, now).await?;
    // Where the operation reads the repository, and before each later chunk:
    scope.enforce_stored(store, action, resource, policy, now).await?;
    Ok(())
}
```

`authz::check_stored(store, evidence, action, resource, policy, now).await` runs the steps and gives the `Checked`
scope, or an `authz::Failure`: a `Refusal`, or a failed read of the binding. The scope keeps the version of each record
that the decision read, also of an absent one:

- `scope.enforce_stored(store, action, resource, policy, now).await` reads these records again with one
  `Store::read_keys`. It refuses with `Stale` when one changed: check again. A scope that read no record reads nothing.
- `scope.enforce` and `authz::check` read no store. They refuse a decision that needs a record with
  `Undecided(Undecided::Store)`.
- `scope.gate(&mut proposal)` adds each record to the reads of the commit. A commit after a change of one of them
  refuses with a conflict.

A step over a bound refuses with `Undecided(Undecided::Bound)` before the next read: a fifth step that reads, a step
with no key or more than four keys, or a key that the decision named before. A change of a record raises no policy
version, so it stops no grant: each check of a grant asks the policy again ([Check the request of an
agent](#check-the-request-of-an-agent)).

`check_stored` is in the `Verify` cost class: one read for each step that reads, at most four. `enforce_stored` is at
most one read. A record of a stored policy has the kind `Kind::Tuple` of the [storage contract](storage.md#record-kinds).
`Kind::Tuple.digest(&form)` gives its key from the SHA-256 digest of a CBOR form.

A stored policy can keep its own rules in the policy record of its owner. `superseded()` then gives `true` after a
decision read a later version of that record, and the policy permits nothing. An `Auth` with
`Builder::stored(load)` loads the policy again before its next operation. The default of `superseded()` is `false`.

With an `Auth`, `auth.check(&evidence, &action, &resource).await` runs `check_stored` with the policy of the `Auth`,
and `auth.enforce(&scope, &action, &resource).await` runs `enforce_stored`.

## Decide for an enforcement point in another process

A decision point that holds no evidence, such as the [evaluation endpoints of
AuthZEN](http-binding.md#answer-the-decisions-of-another-service), decides with
`authz::evaluate(store, &request, stated, policy, now).await`. `stated` is the authentication of the principal as the
enforcement point verified it: `Stated { user_verified, phishing_resistant, authenticated }`. The default states
nothing, so a permit that requires user verification, phishing resistance, or a maximum age then refuses with
`Refusal::Requirements`. The call gives `Ok(())` or the refusal of `check_stored`, and no scope: the enforcement
point asks again at each use. An agent refuses with `Refusal::Agent`. `auth.evaluate(&principal, &action, &resource,
stated).await` runs it with the policy of the `Auth`.

## Check the request of an agent

The request of an agent presents the evidence of an agent credential: the agent proves the possession of the
credential with its key ([Prove possession](credential-format.md#prove-possession)). A client agent of the bearer
bridge, such as an MCP client, has no key: its request presents a bearer token, and `rsauthnz::bridge::bearer` gives
its evidence ([Issue access tokens to an MCP client](bearer-bridge.md)). The credential names the agent,
its human owner, the revision of its grant, and the audience. The authority issues it from the grant
([Get an agent credential](grants.md#get-an-agent-credential)), so its issuer asserts the owner and the revision. The
agent never asserts its own owner.

1. Verify the credential with the profile of the audience, `grants.profile(issuer_key, &audience)?.verify(&credential,
   now, &mut budget)`, and check the proof of the agent with `verified.possession(&proof, &challenge, now, &mut
   budget)`. It gives the `Evidence`. For an HTTP request that the agent signs,
   `rsauthnz_http::verify_signature(&profile, &request, now)` verifies the credential and the signature, and the replay
   insert of the signature gives the same `Evidence` ([Sign the requests of an agent](http-signatures.md#verify-a-request)).
   A signed request that commits a transition does step 2 with `checked.check_agent`, so its proposal holds the
   replay insert.
2. Call `authz::check_agent(&grants, store, &evidence, &action, &resource, &policy, now).await`. It gives a
   `Granted` scope, or a `grant::Failure`. With `Auth`, call `routes.agent` or `auth.agent`
   ([Check each request](grants.md#check-each-request)).
3. At each use, call `scope.enforce(store, &action, &resource, &policy, now).await`. For a streamed response, call it
   before each chunk. To show the last use on the active-access page, note the scope after the check
   ([Record last use](grants.md#record-last-use)).
4. For an operation of a permission with a budget, charge its cost first: `scope.charge(store, &unit, cost,
   now).await` ([Set a budget](grants.md#set-a-budget)).
5. For an operation that commits, take the proposal from `scope.propose(operation, request, now)`. Add the changes of
   the operation, and commit it ([Make a transition](transitions.md)).

The check reads the identity of the agent, its grant, the anchor of the agents of its owner, and the retired set of the
authority from one store state (`Store::read_keys`). The keys of the first step of a stored policy join that read, so
a decision from one tuple adds no call of the binding. Each later step reads its keys with each of these keys again.
Then it refuses with a `grant::Error` ([Errors](grants.md#errors)) in this order:

0. `Retired`: each component of the algorithm of the proof, or of the issuer key of the credential, is retired
   ([Retire a broken algorithm](algorithm-retirement.md)). With one retired component of a composite, the check
   serves, and `granted.authentication()` names the remaining guarantee, such as `Authentication::PostQuantum`. Then
   `IssuerRetired`: an emergency rotation retired the issuer key of the credential.

1. `Principal`: the evidence is not of an agent credential of the purpose `rsauthnz:agent` (`grant::purpose()`), or of
   a bearer token of the purpose `rsauthnz:bridge` (`bridge::purpose()`).
2. `Issuer`: another authority issued the credential. An agent of one authority has no access at another.
3. `NotEnrolled`, `Owner`, `Holder`, `Key`: the store has no identity of the agent, or the credential names another
   owner. The proof does not fit the holder of the agent: an enrolled agent proves its key with an agent credential, and
   a client agent presents a bearer token. The key of the proof is not the current key of the agent: a credential of
   the key that a rotation replaced refuses.
4. `NoGrant`, `Revision`: the agent has no grant, or the credential names another revision. A change of the grant
   stops each credential of the earlier revision.
5. `Expired`, `Audience`, `Permission`: the deadline of the grant passed, or the grant does not name the audience of
   the credential or the action on the resource.
6. `Policy`, `Authority`: the grant binds another policy version, or the policy does not permit the owner the action
   on the resource now. `Undecided` for a decision over its bounds.

Thus effective access is the grant intersected with the current authority of the owner. The requirements of the
permit of the owner (`user_verified`, `phishing_resistant`, `max_age`) do not apply to the agent. They are
requirements on the evidence of the owner, and the issue of the grant took a fresh user verification of the owner.

The scope gives `agent()`, `owner()`, `revision()`, `deadline()`, `approval()`, and `budget()`. The deadline is the
earliest of the grant deadline, the end of the permit of the owner, and the end of the credential. `approval()` is
`Approval::Required` when the permission has an approval mark, and `Approval::Above(threshold)` when it has a
threshold. `needs_approval()` says whether the operation needs an approval of the owner.

`Granted::enforce` keeps no copy of the state. It refuses another action or resource with `Permission`, another
policy version with `Policy`, and a time at or after the deadline with `Expired`. It refuses with `Limited` when the
owner limits the action with a budget or an approval, and the scope holds no charge or no approval of its operation.
Then it reads the identity, the grant, and each record of the decision of the policy again with one
`Store::read_keys`. It refuses with `NotEnrolled` after a revocation of the agent, `Key` after a rotation, `NoGrant`
after a revocation of the grant, `Revision` after a change, and `Policy` after a change of a record of the decision.
Thus pending work and a streamed response stop at their next use.

`Granted::propose` gives a proposal whose audit names the agent as its actor, its owner as a separate field
([Audit and outcome records](storage.md#audit-and-outcome-records)), and the action of the scope. Its request is
`[resource, request]`. The commit reads the identity, the grant, the policy version, and each record of the decision of
the check, and it ends at the deadline. So a revocation, a change, a rotation, a relevant policy change, or a change of
a record of the decision before the commit refuses it.
`Proposal::new` refuses an agent actor with `transition::Error::Agent`, so no audit of an agent request lacks its
owner.

This example is the second example of the `rsauthnz::authz` module documentation:

```rust
use rsauthnz::authz::{self, Policy};
use rsauthnz::evidence::Evidence;
use rsauthnz::grant::{Failure, Grants};
use rsauthnz::id::{Action, Id, Resource};
use rsauthnz::store::Store;
use rsauthnz::time::Reading;

/// A streamed read by an agent: one check, then one use of the scope before each chunk. A revocation, a change of
/// the grant, or a rotation of the key stops the stream at its next chunk.
async fn stream_repo<S: Store>(
    grants: &Grants,
    store: &mut S,
    evidence: &Evidence,
    (action, resource): (&Id<Action>, &Id<Resource>),
    policy: &(impl Policy + ?Sized),
    mut now: impl FnMut() -> Reading,
    chunks: &[&[u8]],
    mut send: impl FnMut(&[u8]),
) -> Result<(), Failure<S::Error>> {
    let scope = authz::check_agent(grants, store, evidence, action, resource, policy, now()).await?;
    for chunk in chunks {
        scope.enforce(store, action, resource, policy, now()).await?;
        send(chunk);
    }
    Ok(())
}
```

`check_agent` and `enforce` are in the `Verify` cost class. A check reads four keys and the keys of the first step of
its decision in one read, makes one SHA-256 digest of the key of the agent, and makes one policy decision. Each later
step of the decision is one more read. Each `enforce` reads the four keys and the records of the decision in one read.

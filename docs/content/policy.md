# Store the policy as data

`rsauthnz-policy` keeps the [authorization policy](authorization.md) of an application as records of its store. You
change who holds an action with a commit, and no build. A server that cannot compile the policy of each customer
needs it. Each other application can keep a compiled `Policy`.

The policy does no I/O and holds no relation in memory. Each decision reads the records of its paths from one store
state, in at most four reads.

## The model

The model is relationship-based access control with three records:

| Record | Meaning | Example |
| --- | --- | --- |
| Tuple | One principal has one relation to one resource. It can have an end | `alice` is `admin` of `rsauthnz:site` |
| Link | One resource has one relation to at most 4 other resources | `acme.doc:1` has the `parent` `acme.folder:7` |
| Rule | An action holds for a principal that a path of relations reaches from the resource | `acme.doc:read` holds for `parent`, then `viewer` |

A path has zero or more link relations, then one tuple relation. The decision starts at the resource of the request,
follows each link, and reads the tuple of the principal at each resource that it reaches. A principal holds an action
when one rule of the action holds. The decision takes the rule whose tuple ends last, with the evidence requirements
of that rule. When two rules end at the same time, or have no end, it takes the first one in the order of the rules.
A tuple names a human or a workload. An agent has access only through the [grant](grants.md) of its owner.

No rule names another rule, so the rules have no cycle. A cycle of links ends at the length of its path.

Each bound applies before the work:

| Bound | Value | Over the bound |
| --- | --- | --- |
| Relations of one path (`PATH_MAX`) | 4 | `Rules::new` refuses with `Error::Bound` |
| Rules of one policy (`RULES_MAX`) | 64 | `Rules::new` refuses with `Error::Bound` |
| Resources of one link (`LINK_MAX`) | 4 | The change refuses with `Error::Bound` |
| Reads of one decision (`authz::STEPS_MAX`) | 4 | The check refuses with `Undecided::Bound` |
| Records of one read (`authz::STEP_KEYS_MAX`) | 4 new records | The decision reads the rest in its next read |
| Record keys that one step derives (`STEP_WORK_MAX`) | 64 | The check refuses with `Undecided::Bound` |

## Before you start

- Add `rsauthnz-policy` beside `rsauthnz`. It adds no other crate.
- Build the `Auth` with `.stored(Stored::load)` in place of `.authorization(policy)`.
- Commit the first rules from the setup of the host. Until then, each operation that needs the policy refuses with
  `auth::Error::NoPolicy`.

## Set up the first rules

This example is the example of the `rsauthnz_policy` crate documentation, so it compiles and runs. It stores the
policy of the [web example](web-example.md) as data: an administrator of the site may invite a new account.

```rust
use core::time::Duration;

use rsauthnz::auth::{self, Auth};
use rsauthnz::authz::{Requirements, Stated};
use rsauthnz::custody::{FileCustody, Isolation};
use rsauthnz::id::{Id, Principal};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::transition::OperationId;
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_policy::{By, Change, Policies, Relation, Rule, Rules, Stored, Tuple};

// The clock of the host. A real host reads its system clock.
let clock = || Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
let custody = FileCustody::open(&dir, Isolation::User)?;
// The `Auth` loads its policy from the policy record of the store.
let site = Auth::builder("https://app.example", "Example").stored(Stored::load);
let auth = ready(site.build(Memory::new(Schedule::None), &custody, clock))?;

// The rule: an administrator of the site may invite, within 5 minutes of a sign-in with user verification.
let admin = Relation::new("admin")?;
let rules = Rules::new(vec![Rule {
    action: auth::invite_action(),
    path: vec![admin.clone()],
    requires: Requirements {
        user_verified: true,
        phishing_resistant: true,
        max_age: Duration::from_secs(300),
    },
}])?;
// The tuple: alice is an administrator of the site.
let alice = Principal::Human(Id::new("app.example", "alice")?);
let resource = auth::invite_resource();
let tuple = Tuple {
    resource: &resource,
    relation: &admin,
    principal: &alice,
};

// The setup of the host commits the first rules and the first administrator.
let host = Principal::Workload(Id::new("app.example", "setup")?);
let policies = Policies::new(auth.authority().clone(), auth.limits());
for change in [Change::Rules(&rules), Change::Tuple(tuple, None)] {
    let (now, mut slot) = (auth.now(), ready(auth.slot())?);
    let (store, driver, random) = slot.parts();
    let operation = OperationId::random(random);
    let (proposal, plan) = ready(policies.change(store, By::Host(&host), change, operation, now, driver))?;
    ready(slot.commit(proposal, plan, now))?;
}

// The decision for an enforcement point that states a sign-in of alice with user verification.
let stated = Stated {
    user_verified: true,
    phishing_resistant: true,
    authenticated: Some(Duration::from_secs(1_800_000_000)),
};
assert!(ready(auth.evaluate(&alice, &auth::invite_action(), &resource, stated)).is_ok());
let bob = Principal::Human(Id::new("app.example", "bob")?);
assert!(ready(auth.evaluate(&bob, &auth::invite_action(), &resource, stated)).is_err());
```

`ready` gives the output of a future of the memory binding, and `dir` is a new directory for the key files. A real
host awaits each future.

## Change a relation

`policies.change(store, by, change, operation, now, driver)` gives the proposal and the plan of one change. Commit
them with `slot.commit(proposal, plan, now)`, as the example does.

| `Change` | Effect |
| --- | --- |
| `Change::Tuple(tuple, end)` | Writes the tuple. `end` is the end of the relation, as the time since the Unix epoch, or `None` |
| `Change::Remove(tuple)` | Removes the tuple |
| `Change::Link { from, relation, to }` | Writes the link from `from` to each resource of `to`. An empty `to` removes the link |
| `Change::Rules(&rules)` | Writes the rules at a new policy version ([Change the rules](#change-the-rules)) |

`by` names who makes the change:

- `By::Host(&principal)` is the host itself: the setup of the first rules, or the console of an operator. The audit
  names `principal` as the actor. The host checks nothing, so use it only for work that the host authorizes itself.
- `By::Scope(&checked)` is a person or a workload. The scope must be of the guard action of the change on its resource.
  The commit then depends on each record that the check read: it refuses after a change of one of them.

The rules guard their own changes. A change of a relation on a resource needs the action `relation.guard()` on that
resource: `rsauthnz.relation:` and the name of the relation. A rule gives it as each other action. This rule lets
an owner of a document change its viewers:

```rust
Rule {
    action: Relation::new("viewer")?.guard().clone(),
    path: vec![Relation::new("owner")?],
    requires,
}
```

Then the owner changes a viewer with a scope of that action:

```rust
let viewer = Relation::new("viewer")?;
let scope = auth.check(access.session().evidence(), viewer.guard(), &document).await?;
let change = Change::Tuple(Tuple { resource: &document, relation: &viewer, principal: &bob }, None);
let (proposal, plan) = policies.change(store, By::Scope(&scope), change, operation, now, driver).await?;
```

A removed tuple refuses at the next check. A commit whose check read the tuple refuses with a conflict. A change of
the tuple of another person stops no grant.

## Check an operation

| Operation | Use |
| --- | --- |
| `auth.check(&evidence, &action, &resource).await` | The check of a person or a workload. It gives the `Checked` scope |
| `auth.enforce(&scope, &action, &resource).await` | Each use of the scope. It reads the records of the decision again, and refuses after a change of one |
| `scope.gate(&mut proposal)` | Adds the records of the decision to the reads of a commit |
| `routes.agent(&request, &action, &resource).await`, `routes.agent_limited(…)` | The check of the request of an agent, with no change ([Check each request](grants.md#check-each-request)) |

A grant keeps only the actions that its owner holds at its issue. Each request of the agent asks the policy for its
owner again, so the agent loses an action when its owner loses the relation.

A stored decision needs a store. `authz::check` and the three operations of `rsauthnz::workload` read no store, so
they refuse a stored policy with `Undecided::Store`. Give them a compiled policy of the operator.

## Change the rules

`Change::Rules(&rules)` writes the rules at a new policy version. Its guard is the action `rules_action()`
(`rsauthnz.policy:rules.change`) on the resource `site(&authority)`, which is `rsauthnz:site` for an `Auth`.

A rule change is a policy change:

- Each scope and each commit of the earlier version refuses.
- Each [grant](grants.md#change-a-grant) of the earlier version stops until its owner changes it.
- Each server loads the new rules by itself. The first decision of a server after the change reads the new policy
  record and refuses. The next operation loads the new rules. No server decides by rules that a change replaced.

A change of a tuple or a link raises no policy version.

## Answer another service

A service in another language asks the same policy at the evaluation endpoints of AuthZEN 1.0
([Answer the decisions of another service](http-binding.md#answer-the-decisions-of-another-service)). The endpoints
serve a compiled policy too.

## Restore and export

- A restore from an older snapshot keeps the current rules: the policy record is an anchor of the authority.
- A removed or replaced tuple or link enters the [restore journal](restore.md), so no restore brings it back.
- A restore keeps no tuple and no link from after its snapshot, as it keeps no grant from after it. Write them again.
- An [export](export.md) holds each record of the policy.

## Record forms

Each record is canonical CBOR. The [audit record](storage.md#audit-and-outcome-records) of each change holds the new
record, so a replay of the [audit log](storage.md#read-the-audit-log) gives the policy at a past time.

| Record | Key | Form |
| --- | --- | --- |
| Rules | `store::policy_key(&authority)` | `["rsauthnz.policy.rules.1", [[action, [relation, …], user verified, phishing resistant, maximum age in seconds or null], …]]` |
| Tuple | `Kind::Tuple` with the SHA-256 digest of `["rsauthnz.policy.tuple.1", authority, resource, relation, principal]` | `["rsauthnz.policy.tuple.1", resource, relation, principal, end in seconds or null]` |
| Link | `Kind::Tuple` with the SHA-256 digest of `["rsauthnz.policy.link.1", authority, resource, relation]` | `["rsauthnz.policy.link.1", resource, relation, [resource, …]]` |

## Bring a model from another system

A model of OpenFGA or SpiceDB defines relations from other relations. Here a rule gives an action directly, so write
one rule for each path that gives the action:

| Model of the other system | Rules here |
| --- | --- |
| `viewer` includes `editor` | One rule of the action for `viewer`, and one for `editor` |
| `viewer` from `parent` | One rule of the action for `parent`, then `viewer` |
| A group as a subject | A link from the resource to the group, and one rule for that link, then `member` |

A model with an intersection, an exclusion, a condition on an attribute, or a public subject has no form here. Keep a
compiled `Policy` for it.

## Errors

`policies.change` gives a `Failure`: a failed read of the binding, or one of these refusals.

| `Error` | Cause | Recovery |
| --- | --- | --- |
| `Bound` | More than 4 resources of a link, or a record form over the limits | Refuse |
| `Agent` | The principal of a tuple is an agent | Refuse. Grant the agent access through its owner |
| `Scope` | The scope is of another action or resource than the guard of the change | Refuse. Check the guard action |
| `Unchanged` | The store holds the record as the change gives it, or holds no record to remove | Refuse. Nothing changes |
| `Driver(_)`, `Transition(_)` | The driver or the proposal refuses | The recovery of the error |

## Support

- The policy tests run on macOS arm64 with the memory binding: `cargo xtask test -p rsauthnz-http -E 'test(/policy::/)'`.
- `go-authzen` v0.1.1, an independent AuthZEN client, got the answer of the in-process check for 18 cases on macOS
  arm64, from single evaluations and from one evaluations request. The header of
  `rsauthnz-http/tests/agents/policy.rs` gives the two commands of that run.
- The search endpoints of AuthZEN are not served.

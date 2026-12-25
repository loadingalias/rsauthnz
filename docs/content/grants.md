# Grant an agent access

A grant gives one enrolled agent access to named resource actions, at named services, until a deadline. Its human
owner issues it, changes it, and revokes it. For example, alice lets her build agent read repository `repo-x` at
`acme:api` until 17:00. A write, another repository, another service, and each use after 17:00 refuse. Module
`rsauthnz::grant` gives the operations.

For a site, start with [Give an agent access](quickstart.md#give-an-agent-access): one `Auth` and its route set run
the grant, the list, the revocation, the agent credential, and the check of each request (`routes.agent`). This page
gives the explicit path, on the same mechanisms.

## The model

- An agent identity has at most one **grant** ([Enroll an agent](agent-enrollment.md)). The grant names the agent, its
  owner, the **audiences** (the services that accept the agent), the **permissions** (an action on a resource, both
  identifiers of the application), a **deadline**, and the policy version of its issue.
- Each issue and each change writes a new **revision**: a stamp of the commit driver, so no restore and no other
  server gives one revision twice.
- A grant keeps only the requested permissions that the owner holds at the issue. Thus it never exceeds what the owner
  approved or what the owner holds.
- **Effective access** is the grant intersected with the current authority of the owner. Each check of a use resolves
  the application policy again: the grant holds no copy of the authority of its owner. A permission that the owner
  loses after the issue refuses at the next use.
- A grant binds the policy version of its issue. A relevant policy change raises the version, and each grant of the
  earlier version then refuses until its owner approves a new revision.
- A permission can carry an **approval mark** (`Approval::Required`). The check gives the mark, and an operation of
  the permission then also needs a one-use approval of the owner ([Approve the operations of an
  agent](operation-approval.md)).
- A permission can carry a **budget**: the most that its committed operations cost in each window of time. Within the
  budget, the agent acts with no prompt. A **threshold** (`Approval::Above(threshold)`) asks the owner to approve each
  operation whose cost is over it ([Set a budget](#set-a-budget)).
- A key rotation of the agent keeps its grant: the grant names the agent identity, not its key. A credential of the
  old key refuses, so the agent presents a credential of its new key. A revocation of the grant, or of the agent,
  ends it.
- The agent presents an **agent credential** when it authenticates. It names the agent, its owner, the current revision,
  and one audience of the grant, with the key of the agent as its proof key. It lives 15 minutes by default, and it
  never ends after the grant deadline, so a refresh never extends the grant.
- A grant can carry an **allowance**: its agent then enrolls **child** agents with narrower grants, with no prompt of
  the owner ([Let an agent enroll child agents](#let-an-agent-enroll-child-agents)). A child grant binds the revision
  of the grant of each ancestor, so a change, a revocation, or a stop of an ancestor ends each grant below it.
- The **last use** of a grant is the start of the window in which a host last recorded a use. A host records at most
  one use of each revision in each window (5 minutes by default), and never one commit for each request.

## Before you start

- An enrolled agent ([Enroll an agent](agent-enrollment.md)).
- A passkey site with browser sessions ([Keep a browser session](sessions.md)). An issue and a change need a fresh
  user verification of the owner ([Fresh user verification](accounts.md#fresh-user-verification)).
- The policy of the application, an `authz::Policy` ([Authorize an operation](authorization.md)). The policy record of
  its owner is in the store ([Policy records](storage.md#policy-records)), because each commit reads the policy
  version.
- A commit driver on a storage binding ([Storage contract](storage.md)).
- A `Grants` value: `Grants::new(authority, limits)`, with the authority of the `Agents` of the agents.
- For agent credentials: the issuer key of the authority in custody, as a `custody::Handle` of a composite key
  ([Custody](custody.md)), and its public key at each audience.

## Issue a grant

1. The owner signs in, and chooses the agent, the audiences, the permissions, and the deadline on a page of the
   application. Get a fresh user verification with `Fresh::check(&access, max_age, now)`.
2. Make the `Draft`: its `audiences`, its `permissions`, its `deadline`, and its `allowance`, or `None`
   ([Let an agent enroll child agents](#let-an-agent-enroll-child-agents)). Each `Permission` has a `resource`, an
   `action`, an `approval` (`Approval::NotRequired`, `Approval::Required`, or `Approval::Above(threshold)`), and a
   `budget`, or `None` ([Set a budget](#set-a-budget)). A draft has 1 to `Limits::audiences` (8) audiences and 1 to `Limits::permissions` (32) permissions, each named
   once. A permission is the same as another one when it has the same resource and action. The deadline is the time
   since the Unix epoch, and the issue rounds it down to a whole second.
3. Call `grants.issue(store, &fresh, &agent, &draft, &policy, now, random, &mut driver)`. It gives
   `(proposal, plan, grant)`. Commit the proposal with its plan.
4. After the accepted commit, show the `Grant`. Its `permissions` are the ones that the grant keeps, and its
   `revision` is the stamp of the revision.

The commit reads the session of the verification, the agent identity, the policy version, and the current grant or its
absence. So a sign-out, a revocation of the agent, a policy change, or a second change between the issue and its
commit refuses the commit.

## Change a grant

A change is an issue for an agent that has a grant. Call `grants.issue` with the new draft and a new fresh user
verification. The commit writes a new revision and ends the earlier one, also in the restore journal. Extending the
deadline and adding a permission each need this approval: no other operation changes a grant. A change keeps the
budgets whose unit and window stay the same ([Change a budget](#change-a-budget)).

## Let an agent ask for a grant

An enrolled agent asks its owner for a grant with a reason. It needs no credential, and it gets none before the
approval. The owner approves the request, or a narrower grant, as each grant is issued.

1. The agent makes 32 random bytes: its nonce. Send the same nonce again after a lost response: it is the same
   request.
2. The agent makes the `Draft` that it asks for and a reason of at most `approval::TEXT_BYTES_MAX` (512) bytes, which
   passes the [text check](parser-limits.md#text-shown-to-a-person). `statement` is `approval::ask_statement(&authority, &agent, &draft, reason)`.
   The agent proves its current key over it for the audience whose text is the authority, with the nonce as the
   challenge, as for a credential.
3. With the route set, the agent sends this body to `POST /grant-requests`. The answer is `{"request","expires","page"}`.
   The agent gives `page` to its owner. A notifier outside the site can do it too: each request gives the security event
   [`grant-requested-1`](events.md#grant-requested-1) with the same address.

   ```json
   {"agent":"rsauthnz:<22 base64url characters>","deadline":1800003600,
    "permissions":[{"resource":"acme:repo-x","action":"repo.read"}],
    "reason":"Triage the open issues","nonce":"<base64url of 32 bytes>","proof":"<base64url>"}
   ```

4. The owner opens `page`: your [approval page](operation-approval.md#serve-approvals-through-auth) with `?request=`.
   The page gets the review from `POST /grant-requests/review` with `{"request":…}`. It shows the agent, its name, the
   reason, the deadline, the permissions, and `"held"`: the permissions that the owner holds now. An approval grants
   only those.
5. The owner approves with a fresh user verification: `POST /grant-requests/approve` with `{"request":…}`, or with
   `"deadline"` and `"permissions"` for a narrower grant. The answer is the grant. A grant that names a permission or an
   audience outside the request, or a later deadline, refuses with `approval::Error::Wider`.
6. The agent reads `POST /grant-requests/status`: `pending`, `granted`, or `denied`. After `granted`, it gets a
   credential.

The owner denies with `POST /grant-requests/deny`. A request ends after `approval::ASK_LIFETIME` (24 hours), or at the
deadline that it asks for. A grant request takes a slot of the agent and of its owner from the slots of the pending
approvals ([Approve the operations of an agent](operation-approval.md)), and a denial starts the same cool-down. So an
agent cannot double its requests with a second kind. An agent with a live grant can ask too: the approval changes the
grant.

In process, call `auth.grant_request(&ask)`, `auth.grant_request_review(&access, &id)`,
`auth.grant_request_approve(&access, &id, draft)`, `auth.grant_request_status(&id)`, and `auth.approval_deny(&access,
&[id])`. With the core alone, `approvals.ask` and `approvals.grant_asked` give the proposals to commit.

## Let an agent enroll child agents

An orchestrating agent gives narrower work to child agents with no new prompt of its owner. Each child has its own key,
identity, and audit, and the audit leads from each child to the person.

1. The owner issues the grant of the orchestrator with an `Allowance` in the draft: the most `children` that live at
   one time (1 to `CHILDREN_MAX`, 8), the most levels of grants below it (`depth`, 1 to `DEPTH_MAX`, 3), and the least
   `approval` mark of each permission of a child. `Approval::NotRequired` lets a child act without approval where its
   parent can, and `Approval::Required` makes the owner approve each operation of a child.
2. The child makes its own key pair in custody, and gives its public key to its parent.
3. The parent proves its own key over `agent::child_statement(&authority, &parent, &key, name, &draft)`, with 32 random
   bytes as the challenge, as for a grant request. It sends `agent::Child { parent, key, name, draft, nonce, proof }`
   to `agents.child(store, &child, now, &mut driver)`, or to `auth.agent_child(&child)`. Commit the proposal with its
   plan.
4. The child asks for a credential with its own key ([Get an agent credential](#get-an-agent-credential)).

The draft of a child must be within the grant of its parent: each audience and each permission of that grant, a
deadline no later, each approval mark at least as strict as the mark of the parent and of the allowance, each budget in
the unit of the budget of the parent, and an allowance with fewer levels. A child of the last level has no allowance.
The owner of the child is the owner of the parent, from the identity of the parent, never from the request.

Each check of a child reads the grant of each ancestor from one store state, and each must have the revision that the
grant of the child binds. So a change, a revocation, or a stop of an ancestor ends each grant below it in the commit
that ends the ancestor, and no write goes to each descendant. A child grant never changes: a new grant of the owner for
a child refuses with `Error::Child`, and so does a grant request of a child. To give other work, the parent ends the
child with `agents.end_child(store, &end, now)` (`auth.agent_end_child(&end)`), whose proof covers
`agent::end_statement(&authority, &parent, &child)`, and enrolls a new one. The owner can also revoke a child as each
agent ([Revoke a grant](#revoke-a-grant)). The end of a child frees its place among the children of its parent, and so
does the deadline of its grant. The identity of a child ends at that deadline too, so earlier children do not fill the
store or the list of the owner. After a lost response, send the same enrollment with the same nonce: it is the same
operation, and it gives the same child.

A charge of a child counts in its own budget, if it has one, and in the budget of each ancestor that has one for the
permission, in one commit. So a cost over the rest of one refuses before any effect, also within the budget of the
child. A hold of a child counts in each of these budgets too, and the acknowledgement of the end of an ancestor waits
for it ([A revocation waits for each open hold](#a-revocation-waits-for-each-open-hold)).

## Get an agent credential

A first credential and a refresh are the same request. The agent proves its current key, so it needs no earlier
credential and no challenge from the server.

1. The agent makes 32 random bytes: its nonce. The nonce names the operation of the request.
2. The agent makes a proof of possession of its current key with `credential::ProofDraft::new(&agent_key, &statement,
   &audience, &nonce, now)` ([Prove possession](credential-format.md#prove-possession)). `statement` is
   `grant::statement(&authority, &agent, &audience, lifetime)`. Its custody signs `draft.to_be_signed()`, and
   `draft.finish(&signature, &mut budget)` gives the proof.
3. The agent sends the body. `lifetime` is optional, in whole seconds:

   ```json
   {"agent":"acme:<22 base64url characters>","audience":"acme:api","lifetime":900,
    "nonce":"<base64url of 32 bytes>","proof":"<base64url>"}
   ```

   A run of a [workload that its owner approved once](agent-enrollment.md#approve-a-workload-once) proves its own key,
   and also sends the base64url of the `"key"` and the `"token"` of its platform.
4. The route reads it with `rsauthnz_http::machine_json` and `grant::Body::parse(body)`, and calls
   `grants.credential(store, body.request(None), &issuer, &policy, now, &mut driver)`. It gives a `grant::Pending`.
5. Custody signs `pending.to_be_signed()` with the issuer key. `pending.finish(&signature, &mut budget)` gives
   `(proposal, plan, awaiting)`.
6. Submit the proposal with its plan. `awaiting.release(outcome)` gives the credential
   ([Release a credential](credential-format.md#release-a-credential)). Answer with `released.json()`:
   `{"credential":"<base64url>","expires":<seconds>,"renew_at":<seconds>}`.
7. The agent refreshes at `renew_at`, half the lifetime after the issue, with a new nonce.

`grants.credential` refuses before custody signs:

1. A lifetime past `grant::LIFETIME_MAX` (1 hour) or under one second refuses with `Error::Lifetime`. No lifetime is
   `grant::LIFETIME_DEFAULT` (15 minutes).
2. The proof must verify with the current key of the agent over the statement of this request, or it refuses with
   `Error::Credential`. Thus no party issues a credential in the name of an agent, and the key that a rotation
   replaced gets none.
3. The grant must not have ended, must name the audience, and must bind the current policy version.

The credential ends at the earlier of the issue plus the lifetime and the grant deadline. Its purpose is
`rsauthnz:agent` (`grant::purpose()`). The commit reads the identity, the grant, and the policy version, writes the
issuance record of the credential, and ends at the grant deadline. So a revocation, a change, a rotation, or a policy
change before the commit refuses it. Its audit names the agent and its owner.

At the audience, verify the credential with `grants.profile(issuer_key, &audience)`. During a rotation of the issuer
key, add each other key of the issuer with `profile.with_key(key, until)`.

## Check each request

An agent can prove its key once on a native TLS connection or sign each HTTP request.
The native server keeps the evidence on the connection, and checks it before each action with `auth.agent`.
[Authenticate an agent on a TLS connection](native-sessions.md).
For HTTP, verify the signature of each request. [Sign the requests of an agent](http-signatures.md).
The credential format also supports a verifier-issued challenge. [Prove possession](credential-format.md#prove-possession).
`authz::check_agent` checks it against the store and the policy, and gives a `Granted` scope. The operation enforces
the scope at each use, and an operation that commits takes its proposal from the scope. A revocation, a change, a key
rotation, or a policy change stops the work at its next use and refuses a later commit.
[Check the request of an agent](authorization.md#check-the-request-of-an-agent) gives the steps and the refusals.

With `Auth`, one call checks a request and gives its scope. Select it by what the route does with a limit of the owner:

- `routes.agent(&request, &action, &resource).await?` for each route that charges no cost and takes no approval, such as
  a read. It refuses an action that the owner limits with a budget or an approval of each operation
  (`Error::Limited`), because the route would ignore the limit.
- `routes.agent_limited(&request, &action, &resource).await?` for a route that serves both limits: it
  [charges the cost](#charge-each-operation) and [consumes the approval](operation-approval.md#run-the-approved-operation),
  or it [takes a hold](#hold-a-budget-for-an-effect-in-your-store).

`auth.agent(&evidence, &action, &resource)` and `auth.agent_limited` are the same calls for evidence that you have, such as
that of a native session (`session.evidence()`).

A reader with a signed grant snapshot can verify possession and check the current owner policy offline.
It checks again before each release of data. A budget or an approval requires an online commit.
[Check a grant offline](portable-core.md#check-a-grant-offline)

## Set a budget

A budget lets the owner set a limit once, so the agent acts with no prompt within it. For example, alice lets her
agent pay at most 500.00 EUR from `acct-1` each day, and she approves each payment over 100.00 EUR. The agent cannot
spend more, also with concurrent requests. [Run the operation approval example](operation-approval-example.md) shows a
weekly budget and a threshold in a bank.

1. Give the permission a budget: `Budget::new(unit, limit, window)`.
   - `unit` is an identifier of the application (`Id<Unit>`), such as `iso4217:EUR`.
   - `limit` is a `NonZeroU64` in the smallest step of the unit, such as 50,000 cents.
   - `window` is `Window::Grant`, one window from the issue of the budget to the grant deadline, or
     `Window::Period(duration)`: windows of whole seconds, one after the other from the issue of the budget. A period
     is at least `PERIOD_MIN` (60 seconds), and at most the time from the issue of the budget to the deadline.
2. For a threshold, set `approval: Approval::Above(10_000)`, in the unit of the budget. A threshold needs a budget.
3. Issue the grant with a fresh user verification of the owner ([Issue a grant](#issue-a-grant)).

```rust
use core::num::NonZeroU64;
use core::time::Duration;
use rsauthnz::grant::{Approval, Budget, Permission, Window};
use rsauthnz::id::Id;

let daily = Budget::new(
    Id::new("iso4217", "EUR")?,
    NonZeroU64::new(50_000).expect("a limit that is not zero"),
    Window::Period(Duration::from_secs(86_400)),
);
let pay = Permission {
    resource: Id::new("bank", "acct-1")?,
    action: Id::new("bank", "payments.send")?,
    approval: Approval::Above(10_000),
    budget: Some(daily),
};
```

The windows of a budget run from its issue, not by the calendar, so the core needs no time-zone data. A cap of the
policy on the spending of the owner stays a check of the application in its operation.

### Charge each operation

Each operation of a permission with a budget states its cost. The route states the cost of the operation that it
executes, never the claim of the agent. With a [typed operation](operation-approval.md#declare-a-type-of-operation),
the cost is the value of the cost field of its type: `operation.cost()` gives the unit and the value.

1. Check the request of the agent: `let mut scope = routes.agent_limited(...).await?`, or `authz::check_agent(...)` on
   the explicit path. `scope.budget()` gives the
   budget of the permission.
2. Charge the cost: `scope.charge(store, &unit, cost, now).await?`, or `auth.charge(&mut scope, &unit, cost).await?`
   on the short path. The check reads the record of the window that holds the earliest time of `now`, and the replay
   floor, in one read. A cost over the rest of the window refuses at once with `Error::Spent`, before any effect, and
   charges nothing.
3. When `scope.needs_approval()` is `true`, consume the approval of the operation
   ([Run the approved operation](operation-approval.md#run-the-approved-operation)).
4. Propose with `scope.propose(operation, request, now)`, add the changes of the operation, and commit. The commit
   reads the window record at its version, or its absence, and writes the new sum. It ends at the end of the window by
   the clock of the binding. Its audit keeps the unit and the cost.

A scope of a permission with a budget and no charge proposes nothing: `scope.propose` refuses with
`transition::Error::Cost`. A cost of zero charges nothing. A conflict (recovery `Restart`) means that another operation
charged the window first: check and charge again as a new operation.

For an effect outside the store, such as a call to a payment provider, commit the proposal with the charge alone
first, then run the effect. A failed effect keeps its charge, so the budget is never less strict than the effects. A
lost reply of that commit is an unknown outcome: look up the operation identity (`driver.lookup`), and never charge
again ([Lost responses and restore](#lost-responses-and-restore)). The site does this for a
[call to a provider API](provider-sign-in.md#let-an-agent-call-a-provider-api). For an effect that commits in a store of
the application, take a hold instead
([Hold a budget for an effect in your store](#hold-a-budget-for-an-effect-in-your-store)): a refused effect then gets its
amount back.

So in each window, the committed charges never pass the limit, also with concurrent operations on several servers.
A budget limits what commits, not the rate of requests. One record for each permission and window serializes the
commits of that permission. Near the start of a window, a reading with a large bound charges the window before it.
When the clock of the binding passed the end of that window, the commit refuses, and the agent asks again.

### Hold a budget for an effect in your store

A hold is for an operation whose effect commits in a store of your application, such as the release of a package
registry. The hold counts against the budget as a charge does. Your application then commits the effect, or a refusal,
and settles the hold: a capture makes it a charge, and a void returns its amount. So a refused operation keeps no
charge, and the budget stays as strict as the effects.

1. Check the request of the agent, as in step 1 of [Charge each operation](#charge-each-operation).
2. Write the `operation` identity to your store, so that you can settle the hold after a crash. The identity is yours,
   and one identity holds once. Then take the hold right before your commit:
   `auth.hold(&mut scope, operation, request, &unit, cost, deadline, approval).await?` charges the cost and gives a
   `Hold`. `deadline` is `DEADLINE_DEFAULT` (60 seconds), or at most `DEADLINE_MAX` (300 seconds). `hold.deadline` is
   never after the end of the window of the budget or of the scope. It is the time since the Unix epoch, in whole
   seconds. `approval` is `None`, or `Some((&instance, &approved))`: the instance that the agent names, and the
   [typed operation](operation-approval.md#declare-a-type-of-operation) that you execute. An operation that needs an
   approval consumes it in the commit of the hold, and refuses with `transition::Error::Approval` without one.
3. When `hold.settlement` is `Open`, run one transaction of your store: check `hold.deadline` by your own clock with
   its bound, and write the effect and your receipt. Keep the facts of the hold in the receipt: `operation`, `agent`,
   `owner`, `revision`, `policy`, `approver`, `unit`, `amount`, and `deadline`. After its settlement, the hold stays
   only for the outcome retention of the store of the authority, and at least 300 seconds.
4. If the effect did not commit, commit a refusal instead. Give the receipt and the refusal the same unique key, such
   as the operation identity. Then only one of them can commit, also when the transaction of step 3 is still open.
5. Settle the hold: `auth.capture(&operation).await?` after the effect, or
   `auth.void(&operation, Refusal::new(reference)?).await?` after the refusal. `reference` names your refusal record,
   in 1 to `REFUSAL_BYTES_MAX` (256) bytes. The request binding of the void covers it.

```rust
use rsauthnz::grant::{DEADLINE_DEFAULT, Refusal};

let approval = instance.as_ref().map(|instance| (instance, &approved));
let hold = auth.hold(&mut scope, operation.clone(), request, &unit, cost, DEADLINE_DEFAULT, approval).await?;
// For an open hold, the application checks `hold.deadline` and commits the release and its receipt in one transaction.
// Else it commits a refusal under the key of the receipt.
if release_committed(&hold) {
    auth.capture(&operation).await?;
} else {
    auth.void(&operation, Refusal::new(b"refusal:release-7")?).await?;
}
```

- **Only your application settles.** The audit of a capture or a void names your site, never an agent.
- **Settle each hold, also after a crash.** `hold.deadline` is the last time to start the effect, and your transaction
  can commit later. So time settles no hold: it stays open until you capture or void it, also after its deadline and
  after the window of its budget. After a crash, capture the hold of each effect that committed. For each other
  operation, commit the refusal of step 4 first, and then void.
- **Void each operation that you refuse.** A hold can arrive late, or its reply can be lost. So void the operation
  also when you do not know its hold. With no hold in the store, the void closes the operation identity and gives
  `None`. A hold that arrives later counts nothing, and its `settlement` is `Voided`.
- **A repeated call gives the first outcome.** A second `auth.hold`, `auth.capture`, or `auth.void` of one operation
  gives the same hold with its current settlement, also when the first hold took the last units or the approval. A
  capture after a void, or a void after a capture, refuses with `Error::Settled`. Another request, or another approved
  operation, with the same identity refuses with `transition::Error::Reuse`. So give the approval again in a repeated
  call.
- **A lost reply is an unknown outcome.** `auth.hold_outcome(&operation).await?` gives the hold and its
  `settlement` (`Open`, `Captured`, or `Voided`), or `None`.
- **A hold that no one settles stays open.** It counts until the window ends, and each acknowledgement that covers it
  waits.

#### A revocation waits for each open hold

A revocation commits at once, and the next check of the agent refuses. An open hold of the grant can still commit its
effect in your store. So `revoke_grant`, `revoke_agent`, and `stop_agents` give an `Ack`:

- `Ack::Done`: no covered effect can commit any more, because you settled each covered hold.
- `Ack::Pending { holds, until }`: show the owner each hold with its `operation` and its `deadline`. A reply names at
  most `PENDING_MAX` (64) holds. After `until`, you start no covered effect. An effect that started before it can
  still commit, so the wait ends only with the settlement.

A failure of your application thus delays `Done`, and it never makes a false `Done`. Settle right after your commit or
your refusal, and run the settlement again after a crash. To end the wait at once, commit the refusal of step 4 for each
named operation that has no receipt, and then settle each one.

`auth.pending(&access, Some(&agent)).await?` gives the reply again, such as after a capture or a grant change, and
`auth.pending(&access, None)` after a stop. `auth.policy_pending().await?` names each open hold that checked an
earlier version of your policy. The HTTP routes answer `202` with the holds while the reply is `Pending`
(`GET /grants/pending?agent=…`).

A restore can lose the record of an open hold, and then no reply names it. Thus for 300 seconds after a replay floor,
such as the start of a memory store, each reply is `Pending`, also with no named hold. After a restore, close the
operations with no outcome before you serve ([Restore](restore.md#settle-the-holds-of-an-application)).

On the explicit path, `scope.hold(operation, request, deadline, now)` gives the proposal and the hold, and
`grant::hold::settle(store, &operation, settle, actor, now, limits)` gives the hold after the settlement and its
proposal, or no proposal after an earlier settlement. After a void with no hold, it gives no hold.
`grant::hold::read(store, &operation, limits)` reads a hold. `grants.ack(store, owner, agent, now)` gives the `Ack` of
a revocation or a change of the grant of `agent`, or of a stop with `None`.

### Check and hold from a backend in another process

A backend that does not run `Auth`, such as the backend of an application on a managed service, calls `POST /backend`
of the [HTTP binding](http-binding.md). It forwards the signed request of the agent as it received it: the method,
the target, each header, and the SHA-256 digest of the body. The body stays at the backend, so an upload can have any
size. The route verifies the signature of the agent and takes its replay record, as the route of the application does.
So a backend cannot spend the budget of an agent with no request of that agent, and a request whose signed parts
changed refuses.

| Call | Use | Answer |
| --- | --- | --- |
| `["check", method, target, headers, digest, action, resource]` | A route that holds nothing, such as a read. It refuses an action that the owner limits, as `routes.agent` does | `{"agent","owner","revision"}` |
| `["precheck", …]` with the same members | A request that comes before its operation, such as an upload. It admits a limited action, and serves no limit: the hold of the operation does | `{"agent","owner","revision"}` |
| `["hold", …, operation, unit, cost, deadline, approval]` after the same members | The operation: the hold of its cost, for `deadline` seconds | The hold |
| `["capture", operation]`, `["void", operation, refusal]` | The settlement after your commit | The hold, or `null` for a void of no hold |
| `["lookup", operation]` | The outcome after a lost answer | The hold, or `null` |

1. Configure `Builder::assertions` and `Builder::workloads`, as for the keys of session assertions. The backend has a
   workload credential for the assertion audience.
2. Encode the call as CBOR, with each header as `[name, value]`. `approval` is `null`, or `[instance, form]`: the text of
   the instance that the agent names, and `approved.form()` of the typed operation that you execute. The site declares
   its type.
3. Sign a proof of possession with the key of the credential over `rsauthnz::auth::call_challenge(&call)`. The proof
   serves only that call.
4. Send `[credential, proof, call]` as `application/cbor`, at most 64 KiB (`routes::BACKEND_BYTES_MAX`). For
   `cbor::encode`, set `limits.bytes` and `limits.string_bytes` to that size. The answer is JSON. Its `revision` is the
   text of the stamp of the grant revision: the clock, a dot, and the identity, such as `"42.7"`.
5. After a lost answer to a hold, send it again with a new signed request of the agent, and with the same approval. The
   route gives the first hold of the operation.
6. `400` refuses your backend: the form of its call, its credential, or its proof. No refusal of an agent has this
   status. Correct the backend, and answer the agent with `503`. Give the agent each other refusal of its request.

### Change a budget

- A change of the grant keeps each budget with the same unit and window on the same permission: its windows and what
  each one spent. A change of the limit or of the threshold keeps the spent sum.
- A new unit or a new window starts a new budget: its windows start at the change, and the first one is empty. So does
  a budget that the change adds.
- A change that moves the deadline also moves the end of the window of a `Window::Grant` budget. That change commits
  before the previous deadline. A change of a grant that ended starts each budget again.
- A revocation ends each budget of the grant. A new grant starts new budgets.

### Inspect a budget

`grants.list` gives each grant with its permissions, so each budget with its `limit`, its `window`, its start
(`budget.since()`), and its threshold (`permission.approval`). `grant.spent` gives the current window of each budget:
`Spent` with the `resource`, the `action`, the `start` and the `end` of the window that holds the earliest time of the
reading, and the `sum` of its committed charges.

### Paths that serve no limit

A path that commits nothing through the store of the authority never admits an action that the owner limits with a
budget or an approval of each operation:

- `routes.agent`, `auth.agent`, and each use of a scope (`scope.enforce`) refuse with `Error::Limited`.
- A check of an offline grant refuses with `trust::OfflineError::Online`.
- A JWT access token of the bearer bridge, and the introspection of a reference token, name no such action
  ([Formats and the revocation window](bearer-bridge.md#formats-and-the-revocation-window)).

## Record last use

Each host keeps a `grant::Usage` table: `Usage::default()`, or `Usage::new(granularity, capacity)` with a granularity
of whole seconds. The default granularity is 5 minutes (`GRANULARITY_DEFAULT`), and the default capacity is 4,096
grant revisions in one window (`USES_DEFAULT`).

1. After each check, call `usage.note(&scope, now)`. It gives a `LastUse` for the first use of the grant revision in
   the window of `now`, and `None` for each other use.
2. For a `LastUse`, call `grants.record(store, &last_use, now).await`. It gives `None` when the store holds this use
   or a later one. Else submit its `(proposal, plan)`.
3. Take no action for a conflict or a lost response: the next use in a later window records the use again.

The record holds the revision and the start of the window, and it ends at the grant deadline. Its operation identity
is the SHA-256 digest of the grant, the revision, and the window, so a second host that noted the same use commits
once. The commit reads the grant, so a change or a revocation drops it. Its audit names the agent and its owner, so the
audit also shows each use that a host recorded.

A full table notes no new revision until the next window. A host that restarts starts with an empty table, so it can
record one more use in that window.

## Revoke a grant

The owner revokes a grant from a signed-in session. A revocation only removes authority, so it needs no fresh user
verification.

1. Check the session of the owner, and call `grants.revoke(store, &access, &agent, now, random)`.
2. Commit the proposal and its plan.

The commit ends the grant at the revision that it read, so a change that read the same revision conflicts. A
revocation by another human refuses with `Error::NoGrant`. A revocation of the agent (`agents.revoke`) ends its grant
in the same commit. An open hold can still commit its effect after it
([A revocation waits for each open hold](#a-revocation-waits-for-each-open-hold)).

## Stop each agent at once

The **one stop** ends each agent of the owner and each of their grants in one commit: for example, after the owner
finds that an agent leaked its key. The owner calls it from a signed-in session, with no fresh user verification, as
a revocation.

1. Check the session of the owner, and call `agents.stop(store, &access, now, random)`. On the short path, call
   `auth.stop_agents(&access)`, or send `POST /agents/stop` with `{}`.
2. Commit the proposal and its plan.

Each owner has one anchor record of its agents, and each agent identity binds its version at the enrollment. The
stop ends that record, so the commit has one change for any number of agents. Each check of an agent reads the anchor
with its identity, its grant, and the retired set, in one store call, so a request pays no extra round trip:

- A signed request, a native session, and a bridge token of an agent of the owner refuse with `Error::NotEnrolled` at
  their next check. A refresh of a bridge token refuses too.
- An operation or an enrollment that read the anchor before the stop conflicts at its commit.
- The first trust snapshot after the stop signs no grant for each agent, so an offline verifier refuses within its
  stated window.
- A pending approval of an agent of the owner refuses at its approval.
- An open hold can still commit its effect, so the reply waits for it
  ([A revocation waits for each open hold](#a-revocation-waits-for-each-open-hold)).
- The restore journal keeps the stop, as it keeps each revocation, so a restore from an older snapshot revives no
  agent.

The agents of other owners keep their access. After the stop, the list of the owner shows no agent, and the owner
enrolls and grants again: the next enrollment writes a new anchor record. The records of each stopped agent stay in
the store and serve nothing.

## The active-access page

The active-access page of the owner shows the sessions and the agents together:

- The sessions: `sessions.list(store, &access, after, now)` ([Sign out, list, and revoke](sessions.md#sign-out-list-and-revoke)).
- The agents: `auth.agents(&access, after)`, or `grants.list(store, &access, after, now)`. It gives one `Page` of the
  agents of the owner, each a `Listed` with its `identity`, its `route`, and its `grant`. Show the verified `workload`
  of the identity first, then its `fingerprint()`, and its `name` as the claim of the agent. `grant` is the grant that
  did not end, with its audiences, permissions, allowance, deadline, revision, `last_use`, and `spent` ([Inspect a
  budget](#inspect-a-budget)), or `None`: the agent has no access. The last link of its `chain` names the parent of a
  child. `last_use` is the start of the window of the last recorded use of the current revision, or `None`: a change
  shows no use until the next one.

One range read gives at most `PAGE_MAX` (64) records: for each agent, its grant, the last use of the grant, its entry,
and the slots of its children, next to each other. A full page that ends within the records of an agent leaves that
agent to the next page. `page.next` is the key after which the next page starts, or `None`. Then the list reads the
identity of each agent and the window record of each budget on the page, at most `store::READ_KEYS_MAX` (20) keys in
each store call.

Each commit that binds an agent identity also writes its entry under its owner, on each route of
[Enroll an agent](agent-enrollment.md#choose-a-route) and for each client of the bearer bridge. A revocation of the
agent ends the entry. So the page lists a new agent before any grant: mark each agent with no grant, so the owner sees
an agent that they did not add, and revokes it.

A recovery of the owner account ends the sessions of the account and keeps each grant. After a recovery, the owner
reviews the agents on this page and revokes each one that they did not add.

## Who had access at a time

Each audit record of a grant issue, change, or revocation, of a policy change, and of a one stop holds the changed
records
([Audit and outcome records](storage.md#audit-and-outcome-records)). So a replay of the [audit
log](storage.md#read-the-audit-log) answers which grants were live at a past time.

1. Read the grant and policy records of one store state whose agents serve, and the time of that state. Give them to
   `History::new(authority, start, base)`. A history from the start of the store needs no base.
2. Read the later records of the log with `store::settled`.
3. When a page has a `gap`, call `history.gap()`. Then give each record of the page to `history.apply(&record)`.
4. Call `history.grants(at)`. It gives each grant that was live at `at`: written, before its deadline, under the
   current policy version of its owner, and with no one stop of the owner since its write.

`grants(at)` gives `None` when the history does not know: before its start, after a gap, or when no policy record of
an owner is in the history. A missing record never counts as no change. A compiled `Policy` records only its version,
so the replay knows the grants under it, not the authority of the owner. A [stored policy](policy.md#record-forms)
records each rule, tuple, and link change with its data.

## Lost responses and restore

- **A lost response of an issue, a change, or a revocation.** The server looks up the operation. Never submit the
  same request as a new operation: a change can have committed.
- **A lost response of a credential request.** The credential is never released (`Release::Unknown`). The agent asks
  again with a new nonce. The same nonce names the same operation: when it committed, its answer has no credential
  (`Release::Committed`). The same nonce with other values refuses (`transition::Error::Reuse`).
- **A restore.** The restore journal ends each revision that a change replaced and each grant that a revocation
  ended. A restore from a snapshot before a change thus gives no grant: the owner issues it again, and the new revision
  number is after each one that the store gave.
- **A lost response of a charge.** The commit can have charged the budget. Look up the operation identity: the lookup
  finds its one charge. Never charge again as a new operation.
- **A restore and a budget.** A restore from an older snapshot can give a lower sum, while the effects of the lost
  charges stay in the world. So each window that started at or before the replay floor of the restore refuses each
  charge until it ends (`Error::Restored`), and the next window has the full limit. A `Window::Grant` window ends with
  the grant: to give the agent a budget again before that, the owner changes the unit or the window, or revokes the
  grant and issues a new one. A new budget starts after the replay floor: an issue some seconds after a restore or a
  start refuses with `Error::Floor`, and proposes again in a moment.

## Operations

| Operation | Result |
| --- | --- |
| `Grants::new(authority, limits)` | The grants of the agents of one authority |
| `grants.issue(store, &fresh, &agent, &draft, &policy, now, random, &mut driver)` | `(Proposal, Plan, Grant)`: an issue, or a change with a new revision |
| `grants.revoke(store, &access, &agent, now, random)` | `(Proposal, Plan)` of the revocation by the owner |
| `agents.child(store, &child, now, &mut driver)`, `auth.agent_child(&child)` | `(Proposal, Plan, Identity, Grant)` of the enrollment of a child by its parent, or the committed grant of the child ([Let an agent enroll child agents](#let-an-agent-enroll-child-agents)) |
| `agents.end_child(store, &end, now)`, `auth.agent_end_child(&end)` | `(Proposal, Plan)` of the end of a child by its parent, or its commit |
| `agent::child_statement(&authority, &parent, &key, name, &draft)`, `agent::end_statement(&authority, &parent, &child)` | The bytes that the proof of the parent binds |
| `agents.stop(store, &access, now, random)`, `auth.stop_agents(&access)` | `(Proposal, Plan)` of the one stop of the owner; `Error::NotEnrolled` when the owner has no agent |
| `authz::check_agent(&grants, store, &evidence, &action, &resource, &policy, now)` | The `Granted` scope of one request of the agent |
| `routes.agent(&request, &action, &resource)`, `auth.agent(&evidence, &action, &resource)` | The same scope with `Auth`, for a path that serves no limit of the owner |
| `routes.agent_limited(&request, &action, &resource)`, `auth.agent_limited(&evidence, &action, &resource)` | The same scope with `Auth`, for a path that charges the cost and consumes the approval |
| `scope.enforce(store, &action, &resource, &policy, now)` | Checks the scope again at one use, such as one chunk of a stream |
| `Budget::new(unit, limit, window)` | The budget of a permission ([Set a budget](#set-a-budget)) |
| `scope.charge(store, &unit, cost, now)`, `auth.charge(&mut scope, &unit, cost)` | Puts the charge of the cost into the scope, after the check of the rest of the window |
| `scope.propose(operation, request, now)` | The proposal of an operation of the agent, whose audit names the agent and its owner. A permission with a budget needs its charge, and an operation that needs an approval needs its consumption ([Run the approved operation](operation-approval.md#run-the-approved-operation)) |
| `scope.hold(operation, request, deadline, now)`, `auth.hold(&mut scope, operation, request, &unit, cost, deadline, approval)` | The hold of the budget of an operation whose effect commits in your store: `(Proposal, Hold)` of a charged scope, or the charge and the committed `Hold` ([Hold a budget](#hold-a-budget-for-an-effect-in-your-store)) |
| `auth.capture(&operation)`, `auth.void(&operation, refusal)` | The settlement of a hold by the application: the `Hold` after it |
| `hold::settle(store, &operation, settle, actor, now, limits)` | `(Hold, Option<Proposal>)` of a capture or a void, with no proposal after an earlier one |
| `auth.hold_outcome(&operation)`, `hold::read(store, &operation, limits)` | The `Hold` of an operation with its settlement, or `None` |
| `Refusal::new(reference)` | The evidence of a void: the reference of the refusal of the application |
| `scope.agent()`, `scope.owner()`, `scope.revision()`, `scope.audience()`, `scope.action()`, `scope.resource()`, `scope.approval()`, `scope.budget()`, `scope.cost()` | The fields of the scope: the agent, its owner, the revision of the grant, the audience of the credential, the action on the resource, the approval mark, the budget, and the charged cost |
| `scope.needs_approval()` | Whether the operation needs an approval of the owner: the mark, or a charged cost over the threshold |
| `grant::statement(&authority, &agent, &audience, lifetime)` | The bytes that the proof of a credential request binds |
| `grant::Body::parse(json)`, `body.request(run)` | The JSON body of a credential request, and its `grant::Request`, with the checked `agent::Run` of an approved workload or `None` |
| `grants.credential(store, request, &issuer, &policy, now, &mut driver)` | The `grant::Pending` issue of an agent credential |
| `pending.finish(&signature, &mut budget)` | `(Proposal, Plan, credential::Awaiting)` |
| `released.json()` | The answer to the agent |
| `grants.profile(key, &audience)` | The `credential::Profile` that verifies the agent credentials at the audience, also in an `httpsig::Profile` |
| `usage.note(&scope, now)` | A `LastUse` at most once for each revision in each window |
| `grants.record(store, &last_use, now)` | `Option<(Proposal, Plan)>` of the record of a last use |
| `grants.list(store, &access, after, now)`, `auth.agents(&access, after)` | One `Page` of the agents of the owner, each with its identity, and its grant with its last use, or none |

The cost class of each operation that reads the store is `Verify` ([Admit rsauthnz work](admission.md)). An issue
makes two keyed lookups and one policy decision for each permission of the draft. A credential request makes two
keyed lookups and checks one composite proof. A check reads two keys in one read, makes one SHA-256 digest, and makes
one policy decision. Each `enforce` reads two keys in one read, and a charge reads two keys in one read for each budget.
A check and each `enforce` of a child add one read of the grant of each ancestor, at most `DEPTH_MAX` (3). The
enrollment of a child checks one composite proof and makes three reads. A hold adds
one read and one commit, a capture one read and one commit, and a void two reads and one commit. An issue with
a new budget reads the replay floor too. `usage.note` is one lookup in memory, and a record of
a last use is one keyed lookup. A revocation makes one keyed lookup, and a listing one range read of at most 64
records and one store call for each 20 identities and budgets on the page. Run the signature of custody in the `External` cost class.

## Errors

Each `grant::Error` implements `transition::Recover`, so `?` gives a `rsauthnz_http::Problem`. The operations that
read the store return `grant::Failure`: `Refused(error)`, or `Store(error)` for a failed read.

| Error | Cause | Recovery |
| --- | --- | --- |
| `Error::Draft` | The draft has no audience or no permission, names one twice, or has an allowance with no child, more than `CHILDREN_MAX` children, no level, or more than `DEPTH_MAX` levels | Correct the draft |
| `Error::Limit(limit)` | The draft has more than `Limits::audiences` audiences or `Limits::permissions` permissions | Correct the draft, or raise the limit |
| `Error::Deadline` | The deadline is not after the time of the reading | Give a later deadline |
| `Error::Authority` | The owner holds none of the requested permissions, or does not hold the permission of a use now | Refuse |
| `Error::Budget` | A budget of the draft is not valid: a threshold with no budget, or a period under 60 seconds, not of whole seconds, or longer than the time from the start of the budget to the deadline | Correct the draft |
| `Error::Floor` | A new budget starts at or before the replay floor of the store: a start or a restore set it some seconds ago | Propose again in a moment (`Restart`) |
| `Error::Unit` | The unit of the cost is not the unit of the budget | Refuse |
| `Error::Spent` | The cost is over the rest of the budget in its window. Nothing is charged | Refuse. The next window has the full limit, or the owner raises the limit |
| `Error::Restored` | The window started at or before the replay floor of a restore, which can have lost charges of it | Refuse until the window ends |
| `Error::HoldDeadline` | The deadline of a hold is over `DEADLINE_MAX`, or the window or the scope ends before the latest time of the reading | Ask for a shorter deadline, or hold in the next window |
| `Error::NoHold` | A capture found no hold of the operation: none was taken, its record ended after the settlement, or a restore lost it. Or an operation that is not a hold has the identity | Refuse. Nothing is left to settle, and your receipt shows the effect |
| `Error::Settled` | The hold was settled the other way: a capture after a void, or a void after a capture | Refuse. `auth.hold_outcome` gives the settlement |
| `Error::Refusal` | The refusal of a void names no reference, or more than `REFUSAL_BYTES_MAX` bytes | Give the reference of the refusal that the application committed |
| `Error::NotEnrolled` | The store holds no identity of the agent, or the agent has another owner | Refuse |
| `Error::NoGrant` | The agent has no grant of the owner: none was given, it was revoked, or the agent was revoked | Refuse |
| `Error::Retired(primitive)` | The authority retired each component of the key of the agent, of the issuer key, or of the proof ([Retire a broken algorithm](algorithm-retirement.md)) | The agent rotates its key under an accepted composite, or enrolls again |
| `Error::IssuerRetired` | An emergency rotation retired the issuer key of the credential or the token ([Rotate the issuer key](custody.md#rotate-the-issuer-key)) | The agent gets a new credential with its key. A client of the bridge refreshes its token |
| `Error::Principal` | The evidence of a request is not of an agent credential | Refuse |
| `Error::Issuer` | Another authority issued the credential of the request | Refuse |
| `Error::Owner` | The credential names another owner than the identity of the agent | Refuse |
| `Error::Key` | The key of the proof is not the current key of the agent: a rotation replaced it | The agent proves its current key |
| `Error::Holder` | The proof does not fit the holder of the agent: an enrolled agent presents a bearer token, a client agent of the [bearer bridge](bearer-bridge.md) presents a proof of possession, or a client agent asks for an agent credential. Or a credential request has a run for an agent with its own key, or no run for the agent of an approved workload. Or the draft of an agent with no key has an allowance | Refuse |
| `Error::Child` | The agent is a child of another agent, whose grant never changes ([Let an agent enroll child agents](#let-an-agent-enroll-child-agents)) | The parent ends the child, and enrolls a new one |
| `Error::Workload` | The token of a run has another issuer, subject, or claim than the approved workload | Compare the claims of the token with the approval ([Correct a run that refuses](agent-enrollment.md#correct-a-run-that-refuses)) |
| `Error::Revision` | The credential names another revision than the current grant: a change replaced it. For a child, also a change of the grant of an ancestor, which ended the child | The agent gets a credential of the current revision. A child that an ancestor ended stops: its parent enrolls a new one |
| `Error::Expired` | The deadline of the grant passed, or the deadline of the scope of a request: the end of the permit of the owner or of the credential | The owner can approve a new revision, or the agent gets a new credential |
| `Error::Audience` | The grant does not name the audience | Refuse |
| `Error::Permission` | The grant does not name the action on the resource, or the operation of a scope is another action or resource | Refuse |
| `Error::Limited` | The owner limits the action with a budget or an approval of each operation, and the path serves no limit: `auth.agent`, or `scope.enforce` with no charge or no approval | Refuse. A route that serves the limits calls `auth.agent_limited` |
| `Error::Policy` | The grant binds another policy version. At a use of a scope, also a change of a record that the decision of the policy read | The owner can approve a new revision. After a changed record, check again |
| `Error::Undecided(cause)` | The check cannot finish the decision of the policy: `Store` for an offline check that needs a record, and `Bound` for a decision over its bounds ([Decide from records of the store](authorization.md#decide-from-records-of-the-store)) | Refuse |
| `Error::Lifetime` | The lifetime of a credential request is past 1 hour or under one second | Ask for another lifetime, or for the default |
| `Error::Credential(error)` | The proof of a credential request does not verify with the current key of the agent, the signature of custody does not verify, or the issuer key is SLH-DSA | The agent proves its current key over the statement of the request |
| `Error::Malformed` | The JSON body of a credential request is not a request | Correct the body |
| `Error::Granularity` | The granularity of `Usage::new` is not a whole number of seconds, at least one | Correct the granularity |
| `Error::Record` | A record has no valid form | Restore the store from a snapshot |
| `Error::Time` | The time reading has no bound | Use a reading with a bound |
| `Error::Driver` | The commit driver does not serve, or its counter has no next value | Follow its recovery |
| `Error::Transition` | The proposal refuses | Follow its recovery |
| `transition::Error::Cost` | `scope.propose` of a permission with a budget, with no charge | Charge the cost first |

## Limits

- A grant goes from a human to an agent, or from a parent agent to a child within the grant and the allowance of the
  parent. Only a human widens access: `grants.issue` takes the fresh user verification of a passkey session. An agent
  can ask for a grant ([Let an agent ask for a grant](#let-an-agent-ask-for-a-grant)), and give a child only part of
  its own.
- A chain has at most `DEPTH_MAX` (3) levels below the grant of the owner, and a grant at most `CHILDREN_MAX` (8) live
  children. The chain stays in the records of the authority: a verifier with no access to the store cannot check the
  grant of a child, so a child has no offline grant.
- One grant has one deadline. Two deadlines for one agent need two grants, so they need two agents.
- The approval mark is in the grant and in the check. A scope of a permission with the mark proposes an operation only
  with the consumption of a one-use approval ([Approve the operations of an agent](operation-approval.md)).
- A permission has at most one budget, in one unit. A budget limits what commits, not the rate of requests.
- The deadline of a hold is at most `DEADLINE_MAX` (300 seconds) away, the longest lifetime of a session assertion.
  Take the hold right before your commit: no operation renews it.
- An acknowledgement has no longest wait: it is `Done` after the settlement of each covered hold. It reads at most
  4,096 open holds, and with more open holds that the change does not cover, it stays `Pending`.
- A host records last use at the start of a window. The page can thus show a use up to one granularity before the
  latest one, and a restore from an older snapshot can show an earlier one. Last use gives no authority.

## Support

The tests on this Mac (macOS aarch64) run on the memory binding, with the test authenticator of the passkey tests.
They cover a draft wider than the authority of the owner, a permission that the owner loses after the issue, and a
policy change. They also cover the deadline, the draft bounds, a change by another human, and an extension whose
verification ended before its commit. They also cover a change that races a revocation, a restore before a change, a
key rotation and a revocation of the agent, and the active-access page of two humans. Each check presents an agent
credential that the authority issues from the grant, through the JSON body of the request. The tests cover the end at
the grant deadline, a lifetime past the most, a refresh at the deadline, and a proof by another key or for another
audience. They cover repeated checks in one window, a second host, a full table, a change, and a page that ends at
a grant. The tests cover a credential of another authority, of another owner, of an earlier revision, and of a key
that a rotation replaced. They also cover the audit of an operation of an agent, an agent actor outside a scope, a
revocation during a streamed response with pending work, and a policy change, a rotation, and a change during a
scope. The budget tests cover two operations that each need the last units of a window, a cost over the rest, a cost
in another unit, and an operation that states no cost. They also cover a commit after the end of its window by the
clock of the binding, a change of the limit and of the unit, a revocation, and an extension past the previous deadline
with an expiry pass. They cover a restore from an older snapshot, a new budget at the replay floor of a restore, a
lost reply of a charge, the audit of a charge alone, and a threshold. The conformance case `BudgetCharge` passes on
the memory binding ([Conformance](conformance.md)). The hold tests cover an open hold that counts, two holds of
the last units, a void with no refusal and a void that returns its amount once, a capture and a void that race, and a
void before its hold. They also cover a settlement after the window of the budget and an expiry pass, the deadline at
its most and at the end of its window, and a repeated hold. Through `Auth`, they cover a repeated hold, capture, and
void, the lookup of a hold, and two holds of one operation at the same time. They also cover a revocation and a policy
change that wait for a hold long after its deadline.

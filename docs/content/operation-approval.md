# Approve one operation of an agent

A permission of a grant can require approval of each operation ([the approval mark](grants.md)), or of each operation
whose cost is over the threshold of its budget ([Set a budget](grants.md#set-a-budget)). Then the agent asks its owner
to approve one exact operation, and the owner approves it with a passkey. Module `rsauthnz::approval` gives the
operations: the request, its pending instance, the approval with a passkey, and the consumption of the approval in
the commit of the operation.
[Run the operation approval example](operation-approval-example.md) shows the journey in a bank: an agent asks for the
approval of a payment, and a changed amount or payee refuses.

## The model

1. The check of the request of the agent gives its scope (`authz::check_agent`). For a permission with a budget, the
   route charges the cost of the operation first (`scope.charge`). Then `scope.needs_approval()` is `true` for a
   permission with the mark (`Approval::Required`), and for a cost over the threshold (`Approval::Above(threshold)`).
2. The agent gives a canonical description of the operation, which your application defines, such as the canonical
   JSON of a deploy. The library makes a **pending instance**: a random identity of 16 bytes, a random nonce of 32
   bytes, and the complete request. One commit writes it. The instance takes one of the `PENDING_MAX` (8) slots of
   its agent until its consumption or its end.
3. The **challenge** of the WebAuthn assertion of the owner is a SHA-256 digest of the instance identity, the nonce,
   and the complete request. So two requests with identical descriptions get different challenges, and an assertion
   for one instance cannot approve another.
4. The owner approves with a passkey assertion with user verification over the challenge. One commit consumes the
   pending instance and records a one-use **approval** of its digest, with the algorithm of the passkey and the time of
   the approval. The receipt (`Approved`) binds the instance identity, the nonce, and the digest.
5. The operation **consumes** the approval in its own commit. The check compares the digest of the operation that
   executes with the approved digest. So the approval and the operation commit together or not at all.

The complete request names the grant (the authority, the agent, its owner, and the revision of the grant), the
audience of the credential of the agent, the action on the resource, the end of the instance, the cost for a permission
with a budget, and the description. So an approval of one cost never approves an operation of another cost.

WebAuthn does not show the operation to the person: your approval page does. The guarantee is that the signed digest
is the digest of the operation that executes, not that the person read it. Show the description in full, in a form
that a person can read.

## Serve approvals through `Auth`

With `Auth` and its route set ([HTTP binding](http-binding.md)), the journey needs one page and one call in the route
of the operation. The routes need the issuer key and the authorization policy of `Auth`.

1. The agent sends `POST /approvals` with `{"resource","action","description","cost"}`, signed or with its bearer
   token. Send `cost` for a permission with a budget, in the smallest step of its unit, and no `cost` for one with
   none. The
   route checks the request for the action on the resource, as `routes.agent` does, and commits a pending instance
   that ends after 5 minutes. The answer is `{"instance","expires","page"}`. The agent gives `page` to its owner, for
   example as a link in a notification.
2. Serve your approval page at `routes::APPROVAL_PAGE` (`/approve`). The owner signs in, and the page calls the
   browser adapter:

   ```js
   import { approvalReview, approvalApprove } from "/rsauthnz.js";
   const review = await approvalReview();          // The instance of ?instance= of this page.
   show(review.description, review.cost, review.action, review.resource, review.agent);
   await approvalApprove(review);                  // A passkey with user verification. Then {}.
   ```

   A session of another account than the owner gets `403`. A second approval refuses. An approval takes a place of
   its passkey in the admission of `Auth`, as a sign-in does ([Admit rsauthnz work](admission.md#admit-the-commits-of-an-auth)):
   when 8 approvals and sign-ins of one passkey wait or run (`share_max`), the next one gets `503`. A flood with one
   passkey thus leaves places for the approvals of each other owner.
3. The agent asks `POST /approvals/status` with `{"instance"}` until the answer is `{"status":"approved"}`. The
   identity of the instance is a capability for its status: 16 random bytes that only the agent and the owner know,
   and the status tells nothing else. An instance that ended answers `409` with `{"recovery":"restart"}`: the agent
   asks again.
4. The agent sends the operation with the identity of the instance, in a form that your route defines. In the route,
   check the request, charge its cost for a permission with a budget, consume the approval, and commit the operation
   with its changes:

   ```rust
   let mut scope = routes.agent(&request, &action, &resource).await?;
   let auth = routes.auth();
   auth.charge(&mut scope, &unit, cost).await.map_err(routes::problem)?; // A permission with a budget.
   auth.approval_consume(&mut scope, &instance, description).await.map_err(routes::problem)?;
   let mut proposal = scope.propose(operation, value, now)?;
   // Add the changes of the operation to the proposal.
   let mut slot = auth.slot().await.map_err(routes::problem)?;
   slot.commit(proposal, Plan::default(), now).await.map_err(routes::problem)?;
   ```

   `operation` is a new `OperationId` of the operation, and `value` is the CBOR value of its request, which the audit
   keeps.

   `description` and `cost` are the canonical description and the cost of the operation that the route executes,
   not the text or the claim of the agent. A changed operation or cost refuses with
   `Error::Approval(approval::Error::Operation)`.

The sections below give the same steps on the explicit path, with the store and the driver of your application.

## Ask for an approval

1. Check the request of the agent for the action on the resource: `let mut scope = authz::check_agent(...)`. For a
   permission with a budget, charge the cost of the operation: `scope.charge(store, &unit, cost, now).await?`. When
   `scope.needs_approval()` is `true`, the operation needs an approval.
2. Write the canonical description of the operation: the same bytes for the same operation, at most
   `DESCRIPTION_BYTES_MAX` (4,096) bytes. For example, JSON with its members in a fixed order and no spaces:

   ```json
   {"deploy":"repo-x","ref":"v2.1.0","to":"production"}
   ```

3. Propose the instance, and commit it:

   ```rust
   use rsauthnz::approval::Approvals;

   let approvals = Approvals::new(grants.clone());
   let cost = scope.cost(); // `None` for a permission with no budget.
   let request = approvals.request(&mut store, &scope, description, cost, Duration::from_secs(120), now, &mut random);
   let (proposal, plan, instance) = request.await?;
   // Commit the proposal with the plan. The instance serves only after the accepted commit.
   ```

   The lifetime is at most `LIFETIME_MAX` (5 minutes). The instance ends at the earlier of `now` plus the lifetime and
   the end of the scope. The request reads the slots of the agent, and the instance takes a free one at random. An
   agent that holds `PENDING_MAX` (8) instances gets `Error::Pending`: it asks again after its owner approves and it
   consumes an approval, or after an instance ends. The proposal reads the identity of the agent, its grant, and the
   policy version of the scope, so a revocation or a change of the grant before the commit refuses it. It reads the
   absence of the slot, so of two concurrent requests for one free slot, one commits and the other conflicts. Its
   audit names the agent as the actor, its owner, and the action `rsauthnz:approval.request`.
4. Send the owner to your approval page with the text of the instance identity, `instance.id.text()`.

## Approve with a passkey

1. Read the instance on the approval page: `approvals.instance(store, &InstanceId::parse(text)?, now).await?`.
2. Show `instance.request.description` in full, with the agent and the action on the resource. Use
   `instance.challenge()?` as the challenge of the WebAuthn assertion of the owner, with `userVerification` set to
   `required`:

   ```js
   const assertion = await navigator.credentials.get({
     publicKey: { challenge, rpId, userVerification: "required" },
   });
   ```

3. Read the response with `passkey::Assertion::parse(json)`, and propose the approval:

   ```rust
   let (proposal, plan, approved) = approvals
       .approve(store, &rp, &id, &assertion, &policy, now, &mut driver)
       .await?;
   // Commit the proposal with the plan. The receipt `approved` is valid only after the accepted commit.
   ```

The check takes, in order: the pending instance that did not end, the assertion over its challenge from the origin of
the relying party, a passkey of the owner of the instance with user verification and an algorithm that is not retired,
and the current grant of the request. The grant must have the revision of the request, a deadline that did not pass,
the audience, and the permission with the approval mark. The policy must be at the version of the grant and permit the
owner the action on the resource now.

The commit reads the instance, the identity of the agent, the grant, the policy version, the account revision of the
owner, the credential record, and the retired set. A change of each before the commit refuses it. The operation
identity is a digest of the instance identity, so two approvals of one instance commit at most once, and the server
looks up a lost reply by it. The audit names the owner and the request `[id, nonce, digest]`.

A passkey whose signature counter did not advance gives the possible-clone signal, as at a sign-in
([Sign in](passkeys.md#sign-in)). The approval still commits. Its audit action is `rsauthnz:approval.approve.possible-clone`,
and the receipt has `approved.possible_clone`. Your policy decides the response: for example, refuse the operation at
its consumption, or ask the owner to approve again with another passkey.

## Run the approved operation

A scope that needs an approval proposes no operation alone: `scope.propose` refuses with
`transition::Error::Approval`. Consume the approval first, then propose:

1. Check the request of the agent again for the operation: `let mut scope = authz::check_agent(...)`. For a
   permission with a budget, charge the cost of the operation that executes: `scope.charge(store, &unit, cost,
   now).await?`.
2. Write the canonical description of the operation that executes, with the same bytes as the request.
3. Consume the approval into the scope, then propose the operation and add its changes:

   ```rust
   approvals.consume(store, &mut scope, &id, description, now).await?;
   let mut proposal = scope.propose(operation, request, now)?;
   // Add the changes of the operation, then commit the proposal with `Plan::default()`.
   ```

   For a signed request that commits ([HTTP message signatures](http-signatures.md)), consume into
   `pending.scope_mut()` before `pending.propose`.

`consume` reads the approval and the retired set in one store call. The approval must be of the agent, the owner, the
revision of the grant, the audience, and the action on the resource of the scope. The SHA-256 digest of its request
with the executed description and the charged cost must be the approved digest. The proposal then reads the approval at its version, ends
it, and ends at the end of the approval. So:

- The approval and the operation commit together or not at all. A crash before the commit leaves the approval and no
  operation, and the next attempt consumes it.
- A second consumption, also at the same time, refuses or conflicts.
- A revocation of the grant, or a change of the grant that removes the mark, between the check and the commit makes
  the commit conflict: the proposal reads the grant at its version.

To read an approval without a consumption, such as for a page of the owner, call `approvals.approved(store, &id,
now).await?`. It gives the `Approved` receipt: `approved.instance` with the complete request, `approved.digest`,
`approved.algorithm`, `approved.approved`, the time of the approval, and `approved.possible_clone`.

Each check of an approval reads the retired set of the authority in the same store call. An approval whose passkey has
a retired algorithm refuses with `Error::Retired`, unless the retirement names a time of compromise after the approval
([Retire a broken algorithm](algorithm-retirement.md)).

## Calculate a challenge again

An auditor with the description and the fields of the instance calculates the challenge again:

```rust
use rsauthnz::approval::{self, Request};

let request = Request { authority, agent, owner, revision, audience, action, resource, expires, cost, description };
let challenge = approval::challenge(&id, &nonce, &request.form()?)?;
```

`request.form()` is the canonical CBOR array `["rsauthnz.approval.request.2", authority, agent, owner, revision,
audience, action, resource, expires, cost, description]`, with `expires` in whole seconds since the Unix epoch and a
null `cost` for a permission with no budget. The
challenge is the SHA-256 digest of the canonical CBOR array `["rsauthnz.approval.challenge.1", id, nonce, request]`.
`Request::parse(form)` reads the form again. Each of these functions refuses with a typed error, never a panic: a
description that is empty or too long gives `Error::Description`, and a form that is too long gives `Error::Form`. So
you can calculate the challenge of bytes that nobody checked.

## Operations

| Operation | Result |
| --- | --- |
| `auth.approval_request(&scope, description, cost).await` | The pending `Instance` after its commit, on the short path |
| `auth.approval_review(&access, &id).await` | The pending `Instance` for its owner, the account of the session |
| `auth.approval_approve(&access, &id, &assertion).await` | The `Approved` receipt after the commit of the approval by the owner |
| `auth.approval_status(&id).await`, `approvals.status(store, &id, now)` | `Status::Pending` or `Status::Approved` |
| `auth.approval_consume(&mut scope, &id, description).await` | The consumption of [`approvals.consume`](#run-the-approved-operation) with the store of `Auth` |
| `Approvals::new(grants)` | The approvals of the grants of one authority |
| `approvals.request(&mut store, &scope, description, cost, lifetime, now, random).await` | `(Proposal, Plan, Instance)`: the pending instance and the proposal that writes it and its slot |
| `approvals.instance(store, &id, now)` | The pending `Instance` of the identity, for the approval page. One keyed read |
| `instance.challenge()`, `approval::challenge(&id, &nonce, &form)` | The 32 bytes of the WebAuthn challenge, or `Error::Form` |
| `approvals.approve(store, &rp, &id, &assertion, &policy, now, &mut driver)` | `(Proposal, Plan, Approved)`: the approval and the proposal that consumes the instance |
| `approvals.approved(store, &id, now)` | The `Approved` receipt of the instance, after the check of the retired set. One read of two keys |
| `approvals.consume(store, &mut scope, &id, description, now)` | Puts the consumption of the approval into the scope after its checks. One read of two keys and one digest |
| `scope.needs_approval()` | Whether the operation needs an approval: the mark, or a charged cost over the threshold |
| `scope.propose(operation, request, now)` | The proposal of the operation, with the end of the consumed approval |
| `pending.scope_mut()` | The scope of a signed request that commits, for its consumption |
| `instance.id`, `instance.nonce`, `instance.request` | The identity, the nonce, and the complete `Request` |
| `InstanceId::parse(text)`, `id.text()` | The identity and its base64url text of 22 characters |
| `request.form()`, `Request::parse(form)` | The canonical form of a request, or `Error::Description` or `Error::Form`; and its fields |

The checks of the bounds come first, before any digest or commit.

## Errors

Each `approval::Error` implements `transition::Recover`, so `?` gives a `rsauthnz_http::Problem`.

| Error | Cause | Recovery |
| --- | --- | --- |
| `Error::NotRequired` | The operation needs no approval: the permission has no mark, or the cost is not over its threshold | Run the operation with its scope |
| `Error::Cost` | The request states a cost for a permission with no budget, or no cost for a permission with a budget, or the scope holds no charge at the consumption | Charge the cost first ([Set a budget](grants.md#set-a-budget)) |
| `Error::Description` | The description is empty or longer than `DESCRIPTION_BYTES_MAX` (4,096) bytes | Refuse |
| `Error::Lifetime` | The lifetime is zero or longer than `LIFETIME_MAX` (5 minutes) | Refuse |
| `Error::Form` | The bytes are not the canonical form of a request, or a request or its record has no form within `Limits::default()`, such as for identifiers that are too long | Refuse |
| `Error::Instance` | No pending instance has the identity: no commit wrote it, its approval consumed it, or a restore ended it. Also a text that is not of its form | The agent asks again |
| `Error::Expired` | The end of the instance, of the approval, or of the scope passed | The agent asks again |
| `Error::Pending` | The agent holds `PENDING_MAX` (8) instances. Each ends at its consumption or its end | The agent asks again after one ends |
| `Error::Approval` | The store holds no approval of the instance: it is still pending, its consumption ended it, or a restore ended it | The agent asks again |
| `Error::Passkey` | The assertion refuses: `passkey::Error::Challenge` for an assertion over another challenge, also of another instance with an identical description, and `passkey::Error::UserVerification` with no user verification | Follow its recovery |
| `Error::Owner` | The passkey, or on the short path the session, is of another account than the owner of the instance | Refuse |
| `Error::Operation` | The operation is not the approved one: another agent, owner, audience, action, resource, cost, or description | Refuse |
| `transition::Error::Approval` | `scope.propose` of an operation that needs an approval, with no consumption | Consume the approval first |
| `Error::Grant` | The grant of the request is not current: `grant::Error::NoGrant` after a revocation, `Revision` after a change, `Expired` after its deadline, `Permission` without the approval mark, `Policy` for another policy version, or `Authority` when the owner does not hold the permission now | Follow its recovery |
| `Error::Retired` | The authority retired the algorithm of the passkey of the approval after its time of compromise | The agent asks again, and the owner approves with another passkey |
| `Error::Record` | A record has no valid form | Restore the store from a snapshot |
| `Error::Time` | The time reading has no bound | Use a reading with a bound |
| `Error::Transition` | The proposal refuses | Follow its recovery |

## Limits

- WebAuthn does not show the operation to the person. Your approval page does. The approval proves that the signed
  digest is the digest of the request with its description, not that the person read the description. Show it in
  full and in a form that a person can read, before the call of `navigator.credentials.get()`.
- A pending instance and an approval are not authority anchors. Their consumption writes no journal entry, and a
  restore ends each pending instance and each approval: the agent asks again.
- The store keeps one record for each instance, and its approval at the same key, until the end of the instance, at
  most 5 minutes. It keeps one slot record for each instance until its consumption or its end. Expiry removes both.
- One agent holds at most `PENDING_MAX` (8) pending or approved instances. The limit bounds the records that one agent
  can make its owner review. Another agent of the same owner has its own slots.
- The nonce is not a secret: it makes each challenge fresh, as WebAuthn requires.

## Support

The request and the approval run in the tests on this Mac (macOS aarch64), on the memory binding, with the grant tests
and the test authenticator of the passkey tests. The request cases are two requests with identical descriptions, the
calculation of the challenge from the fields and the description, a description over its bound and an empty one,
lifetimes out of their bounds, a permission with no mark, and an instance at the end of its scope. The limit cases are
a request over `PENDING_MAX` and a request of another agent, the slot after a consumption and after the expiry pass,
two concurrent requests for the last free slot, and a request after a restore. The approval cases
are an assertion for another instance with an identical description, a second approval, an assertion with no user
verification, a passkey of another account, an instance past its end, a revoked grant, a new policy version, an approval
over the share of its passkey, a restore, and a retirement of the algorithm of the passkey with and without a time of
compromise. The consumption cases are a proposal with no consumption, a changed description, a replay, another agent, an
approval past its end, a restore, a crash before the commit, a revocation, and a change of the mark before the commit.
The threshold cases are a cost at the threshold with no approval, a cost over it with no consumption, and an approval of
one cost for an operation of another cost. A test of the route set runs the same journey through `POST /approvals`
with a cost.

On 2026-12-01, a person ran the [operation approval example](operation-approval-example.md) on this Mac (macOS 27.2.1)
with a Touch ID passkey, in Brave 1.100.59 (Chromium 158), Firefox 161.0, and Chrome 158.0.8127. The Chrome bundle
updated from build 89 to build 107 during that run. In each browser, the approval committed and the payment served once.
Safari did not run: it omits the `__Host-session` cookie on HTTP.

# Approve the operations of an agent

A permission of a grant can require approval of each operation ([the approval mark](grants.md)), or of each operation
whose cost is over the threshold of its budget ([Set a budget](grants.md#set-a-budget)). Then the agent asks its owner
to approve each exact operation. The owner approves a set of at most 8 operations of one agent with one passkey touch,
and each operation still takes effect at most once. Module `rsauthnz::approval` gives the operations: the declared
types of operation, the request, its pending instance, the approval of a set with a passkey, and the consumption of
each approval in the commit of its operation.
[Run the operation approval example](operation-approval-example.md) shows the journey in a bank: an agent pays within a
weekly budget with no prompt, its owner approves each payment over the threshold, and a changed amount or payee
refuses.

## The model

1. Your application declares each **type of operation** once, as data: an identifier, a version, a title, and at most
   `FIELDS_MAX` (16) fields. Each field has a name, a label, and a kind from a closed set
   ([Declare a type of operation](#declare-a-type-of-operation)).
2. The check of the request of the agent gives its scope (`authz::check_agent`). For a permission with a budget, the
   route charges the cost of the operation first (`scope.charge`). Then `scope.needs_approval()` is `true` for a
   permission with the mark (`Approval::Required`), and for a cost over the threshold (`Approval::Above(threshold)`).
3. The agent gives a **typed operation**: a declared type and one value of each of its fields. The library checks
   each value against its kind before any commit. Then it makes a **pending instance**: a random identity of 16
   bytes, a random nonce of 32 bytes, and the complete request. One commit writes it. The instance takes one of the
   `PENDING_MAX` (8) slots of its agent until its consumption or its end.
4. The **digest** of an instance is a SHA-256 digest of the instance identity, the nonce, and the complete request.
   So two requests for identical operations get different digests.
5. The owner reviews a **set**: at most `PENDING_MAX` (8) pending instances of one agent, which the agent lists in one
   page link. The **challenge** of the WebAuthn assertion of the owner is a SHA-256 digest of the digests of the set,
   in ascending byte order. The approval of one operation is a set of one. So an assertion for one set cannot approve
   another, also a set of identical operations.
6. The owner reads the **card** of each operation: the title of its type, and each field with its label and its
   value. The owner approves with one passkey assertion with user verification over the challenge. One commit
   consumes each instance of the set that is still pending and records a one-use **approval** of its digest, with
   the algorithm of the passkey and the time of the approval. An instance that ended or changed before the approval
   gets no approval, and the others still do. The receipt (`Approved`) of each instance binds the instance identity,
   the nonce, the digest, and the digests of the set, and names the type, its version, and the digest of its
   descriptor.
7. The route that executes the operation builds the typed operation from its own inputs, and **consumes** the approval
   in its own commit. The check compares the digest of that operation with the approved digest. A changed value, type,
   version, or label refuses. The approval and the operation commit together or not at all.

The complete request names the grant (the authority, the agent, its owner, and the revision of the grant), the
audience of the credential of the agent, the action on the resource, the end of the instance, and the canonical form
of the operation. For a permission with a budget, the cost of the operation is the value of the cost field of its type.
So an approval of one cost never approves an operation of another cost.

WebAuthn does not show the operation to the person: the card on your approval page does. The guarantee is that the
card shows each field of the operation that executes with the labels of its type, and no text of the agent outside a
text field. It is not a proof that the person read the card.

## Declare a type of operation

A type is data, so a change of a label is a change of the type. Its **descriptor** is the canonical CBOR form of its
title, its fields, and its cost field, and the digest of the descriptor is part of each operation. So a relabeled
field gives another digest, and an approval of the old card does not serve it. Give a new version for each change, and
declare each version that a route still executes.

This example is also the example of `approval::Type`, and `cargo xtask test` runs it:

```rust
use rsauthnz::approval::{self, Field, FieldKind, FieldValue, Operation, Type};
use rsauthnz::id::Id;

let euro = Id::new("iso4217", "EUR")?;
let fields = vec![
    Field::new("amount", "Amount", FieldKind::Amount { unit: euro.clone(), decimals: 2 }),
    Field::new("payee", "Payee", FieldKind::Iban),
];
let payment = Type::new(Id::new("bank", "payment")?, 1, "Payment", fields, Some("amount"))?;

let payee = |iban: &str| FieldValue::Text(iban.into());
let operation = Operation::new(&payment, vec![FieldValue::Number(12_000), payee("DE89370400440532013000")])?;
assert_eq!(operation.cost(), Some((&euro, 12_000)));
// A wrong check digit of the IBAN refuses, with the index of its field.
let wrong = Operation::new(&payment, vec![FieldValue::Number(12_000), payee("DE89370400440532013001")]);
assert_eq!(wrong.err(), Some(approval::Error::Value(1)));
```

With `Auth`, declare it on the builder: `Auth::builder(origin, name).operation(payment)`. Two declarations of one type
and version refuse at the build.

| Kind | Value | The card shows |
| --- | --- | --- |
| `Amount { unit, decimals }` | A number in the smallest step of the unit, with at most `DECIMALS_MAX` (18) decimals | `250.00 EUR` for 25,000 of `iso4217:EUR` with 2 decimals: the exact digits in the number form of the page language, and the value of the unit as its code |
| `Count { unit, label }` | A number | `3 messages`. The unit is the unit of a budget |
| `Choice(labels)` | The index of one of 1 to `CHOICES_MAX` (8) different labels | The label |
| `Iban` | 15 to 34 capital letters and digits, which the mod-97 check of ISO 13616 accepts | Groups of four characters |
| `Https` | An `https://` URL of at most `HTTPS_BYTES_MAX` (2,048) printable ASCII bytes, with a lowercase domain name, an optional port, and no user information or fragment | The URL, with its host in strong text |
| `Resource` | An identifier of the application in its text form, `namespace:value` | Its text form |
| `Time` | Seconds since the Unix epoch | The time to the second, with the name of its zone: the zone of the device, or of the attribute `time-zone` of the element |
| `Text { max }` | At most `max` bytes, at most `TEXT_BYTES_MAX` (512), that pass the [text check](parser-limits.md#text-shown-to-a-person) | The text as quoted data, labeled as from the request |

A field name has 1 to `FIELD_NAME_BYTES_MAX` (32) bytes: a lowercase ASCII letter, then lowercase letters, digits, and
`_`. The title and each label have 1 to `LABEL_BYTES_MAX` (64) bytes and pass the [text
check](parser-limits.md#text-shown-to-a-person). At most one field is the cost of the type: an `Amount` or a `Count`. A
type with a cost field pays the budgets of its unit: the cost of an operation is the value of that field. A descriptor
has at most `DESCRIPTOR_BYTES_MAX` (12,288) bytes, and the canonical form of an operation at most
`OPERATION_BYTES_MAX` (8,192) bytes. `Type::new` refuses each other declaration with an `approval::Declaration`
([Errors](#errors)).

A type with one `Text` field serves an operation that has no structure. Its card says that the text comes from the
request.

## Serve approvals through `Auth`

With `Auth` and its route set ([HTTP binding](http-binding.md)), the journey needs one page and one call in the route
of the operation. The routes need the issuer key and the authorization policy of `Auth`, and the declared types.

1. The agent sends `POST /approvals`, signed or with its bearer token, with the type, its version, and each value under
   the name of its field:

   ```json
   {"resource":"bank:account-1","action":"bank:payments.send","type":"bank:payment","version":1,
    "values":{"amount":"12000","payee":"DE89370400440532013000"}}
   ```

   Each value is a JSON string. An amount, a count, the index of a choice, and a time are a number in its decimal
   digits, with no sign and no leading zero. JavaScript rounds a JSON number above 2^53 − 1, so a JSON number refuses.
   The route checks each value against its kind before any commit. Then it checks the request for the action on the
   resource, as `routes.agent` does, and commits a pending instance that ends after 5 minutes. The answer is
   `{"instance","expires","page"}`. The agent gives `page` to its owner. A notifier outside the site can do it too: each
   request gives the security event [`approval-requested-1`](events.md#approval-requested-1) with the same address.
   To ask for one touch for several operations, the agent asks for each one, and then gives one link with the
   identity of each instance, at most `PENDING_MAX` (8):

   ```text
   https://app.example/approve?instance=<first>&instance=<second>&instance=<third>
   ```

   A link with more than 8 instances, one instance twice, or instances of two agents gets `403` at the review, before
   the passkey ceremony.
2. Serve your approval page at `/approve` (`auth::APPROVAL_PAGE`), or give its path to `Builder::approval_page`. The
   owner signs in, and the page holds the [approval component](browser-adapter.md#show-an-approval-with-the-component),
   which the route set serves:

   ```html
   <html lang="en">
   <rsauthnz-approval></rsauthnz-approval>
   <script type="module" src="/rsauthnz-approval.js"></script>
   ```

   The element reads the instances of the query of the page, shows the card of each one that is still pending, and
   has two buttons: **Approve with a passkey**, which approves each card with one passkey assertion and user
   verification, and **Deny**, which denies each card. Its events are `reviewed`, `approved`, `denied`, and `failed`.
   Each kind has one renderer in the element, and no value becomes markup. A card with a value that its kind cannot
   render shows nothing, so the element approves nothing that it did not show.

   The review gives `operations`, with the card data of each one in `operation` as
   `{"type","version","title","descriptor","fields"}`. Each field is
   `{"name","label","kind",…,"value"}`: an amount adds `unit` and `decimals`, a count `unit` and `unit_label`, a
   choice `choices`, and a text `max`. Each value is a string, as in the request. A page that renders its own card
   calls `approvalReview()`, `approvalApprove(review)`, and `approvalDeny(review)` of the browser adapter, and renders
   each value as text.

   The approval answers `{"instances":[…]}` with each approved instance. An instance that ended between the review
   and the approval, for example at its denial or its end, gets no approval, and the others still do. A session of
   another account than the owner gets `403`. A second approval refuses. An approval takes a place of
   its passkey in the admission of `Auth`, as a sign-in does ([Admit rsauthnz work](admission.md#admit-the-commits-of-an-auth)):
   when 8 approvals and sign-ins of one passkey wait or run (`share_max`), the next one gets `503`. A flood with one
   passkey thus leaves places for the approvals of each other owner.

   The denial is `POST /approvals/deny` with `{"set"}` of the review, by the owner. One commit ends each instance of
   the set that is still pending and frees its slots. Then each new `POST /approvals` of that agent answers `409`
   until the end of `approval::COOL_DOWN` (5 minutes). An approval and a denial of one instance read it at one
   version, so one of them commits.
3. The agent asks `POST /approvals/status` with `{"instance"}` until the answer is `{"status":"approved"}`, or
   `{"status":"denied"}`: then it stops the operation. The identity of the instance is a capability for its status: 16
   random bytes that only the agent, the owner, and the receivers of the [security events](events.md) know, and the
   status tells nothing else. An instance that ended answers `409` with `{"recovery":"restart"}`: the agent asks again.
4. The agent sends the operation with the identity of the instance, in a form that your route defines. In the route,
   build the typed operation from the inputs of the route, check the request, charge the cost of the operation for a
   permission with a budget, consume the approval, and commit the operation with its changes:

   ```rust
   let declared = auth.operation_type(&Id::new("bank", "payment")?, 1)?;
   let operation = Operation::new(declared, vec![FieldValue::Number(cents), FieldValue::Text(payee.into())])?;
   let mut scope = routes.agent_limited(&request, &action, &resource).await?; // The route serves the limits of the owner.
   if let Some((unit, cost)) = operation.cost() {
       auth.charge(&mut scope, unit, cost).await.map_err(routes::problem)?; // A permission with a budget.
   }
   auth.approval_consume(&mut scope, &instance, &operation).await.map_err(routes::problem)?;
   let mut proposal = scope.propose(id, Value::Bytes(operation.form()), now)?;
   // Add the changes of the operation to the proposal.
   let mut slot = auth.slot().await.map_err(routes::problem)?;
   slot.commit(proposal, Plan::default(), now).await.map_err(routes::problem)?;
   ```

   `id` is a new `OperationId` of the operation. The audit binds the SHA-256 digest of the request, so of the canonical
   form of the operation. Build the operation from what the route executes, never from the text or the claim of the
   agent. A changed operation refuses with `Error::Approval(approval::Error::Operation)`.

   For an operation whose effect commits in your own store, give the approval to the hold in place of this step:
   `auth.hold(&mut scope, id, request, unit, cost, deadline, Some((&instance, &operation)))`
   ([Hold a budget for an effect in your store](grants.md#hold-a-budget-for-an-effect-in-your-store)). A backend in
   another process gives the text of the instance and `operation.form()` in its call
   ([Check and hold from a backend in another process](grants.md#check-and-hold-from-a-backend-in-another-process)).

### List what waits for the owner

A page of decisions needs no identity from an agent. `GET /approvals` gives each pending operation and each pending
[grant request](grants.md#let-an-agent-ask-for-a-grant) of the agents of the signed-in account:

```json
{"approvals":[{"instance":"…","agent":"…","audience":"…","action":"…","resource":"…","operation":{…},"expires":1800000360}],
 "requests":[{"request":"…","agent":"…","name":"…","reason":"…","deadline":1800003600,"expires":1800086400,"permissions":[…]}]}
```

Each kind is in the order of its end. Both kinds share the 16 slots of the owner, so the answer needs no page. An
approval, a denial, or the end of an item removes it from the list. For the decision, open the review of the item:
`approvalReview("?instance=" + instance)`, or `POST /grant-requests/review` with its `request`. In process, call
`auth.approval_list(&access)`.

The sections below give the same steps on the explicit path, with the store and the driver of your application.

## Ask for an approval

1. Check the request of the agent for the action on the resource: `let scope = authz::check_agent(...)`. When
   `scope.needs_approval()` is `true`, or for a permission with a threshold, the operation can need an approval.
2. Build the typed operation of a declared type: `Operation::new(&declared, values)`. It refuses a value outside the
   kind of its field with `Error::Value(index)`, before any read or commit.
3. Propose the instance, and commit it:

   ```rust
   use rsauthnz::approval::Approvals;

   let approvals = Approvals::new(grants.clone());
   let request = approvals.request(&mut store, &scope, &operation, Duration::from_secs(120), now, &mut random);
   let (proposal, plan, instance) = request.await?;
   // Commit the proposal with the plan. The instance serves only after the accepted commit.
   ```

   For a permission with a budget, the type needs a cost field in the unit of the budget, or the request refuses with
   `Error::Cost`. The cost is the value of that field. The lifetime is at most `LIFETIME_MAX` (5 minutes). The instance
   ends at the earlier of `now` plus the lifetime and the end of the scope. Within the cool-down after a denial, the
   request refuses with `Error::CoolDown(until)`. The request reads the slots of the agent and of its owner, and the
   instance takes a free one of each at random. An agent that holds `PENDING_MAX` (8) instances gets `Error::Pending`,
   and an agent whose owner holds `OWNER_PENDING_MAX` (16) across its agents gets `Error::OwnerPending`. The agent
   asks again after an instance of the owner ends: at its consumption, its denial, or its end. The proposal reads
   the identity of the agent, its grant, and the policy version of the scope, so a revocation or a change of the grant
   before the commit refuses it. It reads the absence of the slot, so of two concurrent requests for one free slot, one
   commits and the other conflicts. Its audit names the agent as the actor, its owner, and the action
   `rsauthnz:approval.request`.
4. Send the owner to your approval page with the text of each instance identity, `instance.id.text()`. One page can
   hold at most `PENDING_MAX` (8) instances of one agent.

## Approve with a passkey

1. Read the set on the approval page: `let (instances, set) = approvals.review(store, &ids, now).await?`, with the
   identities `InstanceId::parse(text)?` of the page. The set holds each instance that is still pending, in the order
   of `ids`. More than `PENDING_MAX` identities, one identity twice, or instances of two agents refuse with
   `Error::Set`. When no instance is pending, the review refuses with the error of the first one.
2. Show the card of each `instance.request.operation`, with the agent and the action on the resource:
   `operation.operation_type()` gives the title and the fields, and `operation.values()` the values in field order.
   The record of the instance keeps the descriptor, so the card is the card that the request bound, also after a
   change of the declared types. Use `set.challenge()` as the challenge of the WebAuthn assertion of the owner, with
   `userVerification` set to `required`, and keep `set.text()` for the approval:

   ```js
   const assertion = await navigator.credentials.get({
     publicKey: { challenge, rpId, userVerification: "required" },
   });
   ```

3. Read the response with `passkey::Assertion::parse(json)` and the set with `Set::parse(text)?`, and propose the
   approval:

   ```rust
   let (proposal, plan, approved) = approvals
       .approve(store, &rp, &set, &assertion, &policy, now, &mut driver)
       .await?;
   // Commit the proposal with the plan. Each receipt of `approved` is valid only after the accepted commit.
   ```

   The page gives the set back because an instance that ended has no record from which to calculate its digest, and
   the challenge covers it.

The check takes, in order: each instance of the set that is still pending, with the digest that the set names; the
assertion over the challenge of the set from the origin of the relying party; a passkey of the owner with user
verification and an algorithm that is not retired; and the current identity and grant of the agent. For each pending
instance, the grant must have the revision of its request, a deadline that did not pass, the audience, and the
permission with the approval mark. The policy must be at the version of the grant and permit the owner the action on
the resource now. An instance that ended, or that fails its own checks, gets no approval, and the others still do.
When each instance refuses, the approval refuses with the error of the first one. A pending instance with another
digest than the set names refuses the whole set with `Error::Set`.

The commit reads each approved instance, the identity of the agent, the grant, the policy version, the account
revision of the owner, the credential record, and the retired set. A change of each before the commit refuses it. The
operation identity is a digest of the challenge, so two approvals of one set commit at most once, and the server looks
up a lost reply by it. Two sets that hold one instance read it at one version, so it gets one approval. The audit
names the owner and the request `[challenge, [[id, nonce, digest], …]]` of the approved instances.

To deny a set instead, propose `approvals.deny(store, &owner, set.ids(), now).await?`. One commit ends each instance
that is still pending, frees its slots, and starts the cool-down of the agent.

A passkey whose signature counter did not advance gives the possible-clone signal, as at a sign-in
([Sign in](passkeys.md#sign-in)). The approval still commits. Its audit action is `rsauthnz:approval.approve.possible-clone`,
and the receipt has `approved.possible_clone`. Your policy decides the response: for example, refuse the operation at
its consumption, or ask the owner to approve again with another passkey.

## Run the approved operation

A scope that needs an approval proposes no operation alone: `scope.propose` refuses with
`transition::Error::Approval`. Consume the approval first, then propose:

1. Check the request of the agent again for the operation: `let mut scope = authz::check_agent(...)`.
2. Build the typed operation that executes from the inputs of the route: `Operation::new(&declared, values)`. For a
   permission with a budget, charge its cost: `let (unit, cost) = operation.cost()` and `scope.charge(store, unit,
   cost, now).await?`.
3. Consume the approval into the scope, then propose the operation and add its changes:

   ```rust
   approvals.consume(store, &mut scope, &id, &operation, now).await?;
   let mut proposal = scope.propose(operation, request, now)?;
   // Add the changes of the operation, then commit the proposal with `Plan::default()`.
   ```

   For a signed request that commits ([HTTP message signatures](http-signatures.md)), consume into
   `pending.scope_mut()` before `pending.propose`.

`consume` reads the approval and the retired set in one store call. The approval must be of the agent, the owner, the
revision of the grant, the audience, and the action on the resource of the scope. For a permission with a budget, the
charge of the scope must be the cost of the operation. The SHA-256 digest of its request with the executed operation
must be the approved digest, so a changed value, type, version, or label refuses. The proposal then reads the approval
at its version, ends it, and ends at the end of the approval. So:

- The approval and the operation commit together or not at all. A crash before the commit leaves the approval and no
  operation, and the next attempt consumes it.
- A second consumption, also at the same time, refuses or conflicts.
- A revocation of the grant, or a change of the grant that removes the mark, between the check and the commit makes
  the commit conflict: the proposal reads the grant at its version.

To read an approval without a consumption, such as for a page of the owner, call `approvals.approved(store, &id,
now).await?`. It gives the `Approved` receipt: `approved.instance` with the complete request, `approved.digest`,
`approved.set`, the digests of its set, `approved.algorithm`, `approved.approved`, the time of the approval, and
`approved.possible_clone`.

Each check of an approval reads the retired set of the authority in the same store call. An approval whose passkey has
a retired algorithm refuses with `Error::Retired`, unless the retirement names a time of compromise after the approval
([Retire a broken algorithm](algorithm-retirement.md)).

## Calculate a challenge again

An auditor with the receipt of one approval and the descriptor of its type calculates the digest and the challenge
again, and renders the same card:

```rust
use rsauthnz::approval::{self, Request};

let request = Request::parse(&form, &descriptor)?;
let digest = approval::digest(&id, &nonce, &request.form()?)?;
assert!(approved.set.contains(&digest));
let challenge = approval::challenge(&approved.set)?;
```

The canonical forms, each in deterministic CBOR:

- The descriptor of a type: `["rsauthnz.descriptor.1", title, [[name, label, kind], ...], index of the cost field or
  null]`. A kind is `["amount", unit, decimals]`, `["count", unit, label]`, `["choice", [labels]]`, `["iban"]`,
  `["https"]`, `["resource"]`, `["time"]`, or `["text", max]`.
- An operation: `["rsauthnz.operation.1", type, version, SHA-256 of the descriptor, [values in field order]]`, with a
  number as an unsigned integer and a text as a text string.
- A request: `["rsauthnz.approval.request.3", authority, agent, owner, revision, audience, action, resource, expires,
  operation]`, with `expires` in whole seconds since the Unix epoch and the operation as a byte string.
- The digest of an instance: the SHA-256 digest of `["rsauthnz.approval.instance.1", id, nonce, request]`.
- The challenge of a set: the SHA-256 digest of `["rsauthnz.approval.challenge.2", [digest, ...]]`, with the digests
  in ascending byte order. The order of the cards does not change it.

Each of these functions refuses with a typed error, never a panic: a form that is too long, or bytes that are not a
request with a valid operation of a type with that descriptor, give `Error::Form`. No digest, or more than
`PENDING_MAX` digests, give `Error::Set`. So you can calculate the challenge of bytes that nobody checked.

## Operations

| Operation | Result |
| --- | --- |
| `Type::new(id, version, title, fields, cost)` | A declared type of operation, or an `approval::Declaration` |
| `Auth::builder(origin, name).operation(declared)` | Declares a type for the routes and for `auth.operation_type` |
| `auth.operation_type(&id, version)` | The declared type, or `Error::Type` |
| `Auth::builder(origin, name).approval_page(path)`, `auth.approval_page()` | Names the path of the approval page, and gives its address. The default path is `/approve` |
| `Operation::new(&declared, values)` | A typed operation, or `Error::Value(index)` or `Error::Form` |
| `operation.form()`, `operation.cost()`, `operation.values()` | The canonical form, the unit and the value of the cost field, and the values |
| `declared.descriptor()`, `declared.digest()` | The canonical descriptor and its SHA-256 digest |
| `auth.approval_request(&scope, &operation).await` | The pending `Instance` after its commit, on the short path |
| `auth.approval_review(&access, &ids).await` | `(Vec<Instance>, Set)`: each pending instance for its owner, the account of the session, and their set |
| `auth.approval_approve(&access, &set, &assertion).await` | The `Approved` receipt of each approved instance after the commit of the approval by the owner |
| `auth.approval_list(&access).await` | `(Vec<Instance>, Vec<Asked>)`: the pending instances and grant requests of the account, each in the order of its end |
| `auth.approval_deny(&access, &ids).await` | The denial of each pending instance by the owner, the account of the session, after its commit |
| `approvals.deny(store, &owner, &ids, now).await` | `(Proposal, Plan)`: the proposal that denies each pending instance, ends its slots, and starts the cool-down of its agent |
| `auth.approval_status(&id).await`, `approvals.status(store, &id, now)` | `Status::Pending` or `Status::Approved`, or `Error::Denied` |
| `auth.approval_consume(&mut scope, &id, &operation).await` | The consumption of [`approvals.consume`](#run-the-approved-operation) with the store of `Auth` |
| `Approvals::new(grants)` | The approvals of the grants of one authority |
| `approvals.request(&mut store, &scope, &operation, lifetime, now, random).await` | `(Proposal, Plan, Instance)`: the pending instance and the proposal that writes it and its slot |
| `approvals.instance(store, &id, now)` | The pending `Instance` of the identity. One keyed read |
| `approvals.review(store, &ids, now)` | `(Vec<Instance>, Set)`: each pending instance of `ids`, for the approval page. One keyed read of each, at most `PENDING_MAX` |
| `Set::new(&instances)`, `Set::parse(text)`, `set.text()`, `set.ids()` | The set of at most `PENDING_MAX` instances of one agent, its base64url text, and its identities, or `Error::Set` |
| `set.challenge()`, `approval::challenge(&digests)` | The 32 bytes of the WebAuthn challenge of a set, or `Error::Set` |
| `instance.digest()`, `approval::digest(&id, &nonce, &form)` | The 32 bytes of the digest of an instance, or `Error::Form` |
| `approvals.approve(store, &rp, &set, &assertion, &policy, now, &mut driver)` | `(Proposal, Plan, Vec<Approved>)`: the approval of each instance that passes its checks, and the proposal that consumes them |
| `approvals.approved(store, &id, now)` | The `Approved` receipt of the instance, after the check of the retired set. One read of two keys |
| `approvals.consume(store, &mut scope, &id, &operation, now)` | Puts the consumption of the approval into the scope after its checks. One read of two keys and one digest |
| `scope.needs_approval()` | Whether the operation needs an approval: the mark, or a charged cost over the threshold |
| `scope.propose(operation, request, now)` | The proposal of the operation, with the end of the consumed approval |
| `pending.scope_mut()` | The scope of a signed request that commits, for its consumption |
| `instance.id`, `instance.nonce`, `instance.request` | The identity, the nonce, and the complete `Request` |
| `InstanceId::parse(text)`, `id.text()` | The identity and its base64url text of 22 characters |
| `request.form()`, `Request::parse(form, descriptor)` | The canonical form of a request, or `Error::Form`; and its fields |

The checks of the bounds come first, before any digest or commit.

## Errors

Each `approval::Error` implements `transition::Recover`, so `?` gives a `rsauthnz_http::Problem`.

| Error | Cause | Recovery |
| --- | --- | --- |
| `Error::NotRequired` | The operation needs no approval: the permission has no mark, or the cost is not over its threshold | Run the operation with its scope |
| `Error::Cost` | For a permission with a budget: the type has no cost field, or one of another unit, or the charge of the scope is not the cost of the operation | Declare a cost field in the unit of the budget, and charge `operation.cost()` first ([Set a budget](grants.md#set-a-budget)) |
| `Error::Type` | No declared type has the identifier and the version, or two declarations of an `Auth` have them | Declare the type, or send a declared version |
| `Error::Value(index)` | The value at the index is missing, extra, or outside the kind of its field: such as an IBAN with a wrong check digit, an `http` URL, or a text with a bidirectional control or not in NFC | Refuse |
| `Error::Lifetime` | The lifetime is zero or longer than `LIFETIME_MAX` (5 minutes) | Refuse |
| `Error::Reason` | The reason of a grant request is empty, longer than `TEXT_BYTES_MAX` (512) bytes, or fails the text check | Correct the reason |
| `Error::Wider` | The grant of the approval of a grant request names an audience or a permission that the request does not name, or a later deadline | Approve the request, or a narrower grant |
| `Error::Form` | The bytes are not the canonical form of a request, an operation is longer than `OPERATION_BYTES_MAX`, or a request or its record has no form within `Limits::default()`, such as for identifiers that are too long | Refuse |
| `Error::Instance` | No pending instance has the identity: no commit wrote it, its approval consumed it, or a restore ended it. Also a text that is not of its form | The agent asks again |
| `Error::Set` | A set names no instance, more than `PENDING_MAX` (8), or one instance twice, its instances are of two agents, or its text is not of its form. Or the digest of a set is not the digest of its pending instance | The agent gives a page link with at most 8 instances of one agent, each once |
| `Error::Expired` | The end of the instance, of the approval, or of the scope passed | The agent asks again |
| `Error::Pending` | The agent holds `PENDING_MAX` (8) instances. Each ends at its consumption, its denial, or its end | The agent asks again after one ends |
| `Error::OwnerPending` | The owner holds `OWNER_PENDING_MAX` (16) instances across its agents | The agent asks again after one ends |
| `Error::Denied` | The owner denied the instance | Stop the operation |
| `Error::CoolDown(until)` | The owner denied an instance of the agent, and each new request refuses until `until`, in seconds since the Unix epoch | The agent asks again after `until` |
| `Error::Approval` | The store holds no approval of the instance: it is still pending, its consumption ended it, or a restore ended it | The agent asks again |
| `Error::Passkey` | The assertion refuses: `passkey::Error::Challenge` for an assertion over another challenge, also of another set of identical operations, and `passkey::Error::UserVerification` with no user verification | Follow its recovery |
| `Error::Owner` | The passkey, or on the short path the session, is of another account than the owner of the instance | Refuse |
| `Error::Operation` | The operation is not the approved one: another agent, owner, audience, action, resource, type, version, label, or value | Refuse |
| `transition::Error::Approval` | `scope.propose` of an operation that needs an approval, with no consumption | Consume the approval first |
| `Error::Grant` | The grant of the request is not current: `grant::Error::NoGrant` after a revocation, `Revision` after a change, `Expired` after its deadline, `Permission` without the approval mark, `Policy` for another policy version, or `Authority` when the owner does not hold the permission now | Follow its recovery |
| `Error::Retired` | The authority retired the algorithm of the passkey of the approval after its time of compromise | The agent asks again, and the owner approves with another passkey |
| `Error::Page` | At the build, the path of the approval page does not start with `/`, or it has a query, a fragment, a space, or a character outside ASCII | Correct the path |
| `Error::Record` | A record has no valid form | Restore the store from a snapshot |
| `Error::Time` | The time reading has no bound | Use a reading with a bound |
| `Error::Transition` | The proposal refuses | Follow its recovery |

`Type::new` refuses with an `approval::Declaration`:

| Declaration | Cause |
| --- | --- |
| `Fields` | No field, or more than `FIELDS_MAX` (16) |
| `Name` | A field name that is not of its form, or that another field has |
| `Label` | A title or a label that is empty, longer than `LABEL_BYTES_MAX` (64) bytes, or fails the text check |
| `Kind` | An amount with more than 18 decimals, a choice with no label, more than 8, or two equal ones, or a text with a maximum of zero or over 512 |
| `Cost` | The cost names no field, or a field that is not an amount or a count |
| `Size` | A descriptor longer than `DESCRIPTOR_BYTES_MAX` (12,288) bytes |

## Limits

- WebAuthn does not show the operation to the person. The card on your approval page does. The approval proves that
  the signed digest covers each value and each label of the operation that executes, not that the person read the
  card. Render each field before the call of `navigator.credentials.get()`, and each value as text.
- A pending instance and an approval are not authority anchors. Their consumption writes no journal entry, and a
  restore ends each pending instance and each approval: the agent asks again.
- The store keeps one record for each instance, with the descriptor of its type, and its approval at the same key, until
  the end of the instance, at most 5 minutes. A denial keeps the denial at that key until the same end. The store
  keeps one slot record of the agent and one of the owner for each instance until its consumption, its denial, or its
  end, and one cool-down record of each denied agent until its end. Expiry removes each.
- One agent holds at most `PENDING_MAX` (8) pending or approved instances, and one owner at most `OWNER_PENDING_MAX`
  (16) across its agents. So one set holds at most 8 instances, and one approval commit writes at most 8 approvals. A grant request takes a slot of each too
  ([Let an agent ask for a grant](grants.md#let-an-agent-ask-for-a-grant)). These limits bound the cards that agents
  can make one owner review. After a denial of either kind, the agent waits for `COOL_DOWN` (5 minutes) before it
  asks again.
- A denial pays for no anchor either. A restore ends each cool-down, as it ends each pending instance: a cool-down is
  flood control, not authority.
- The nonce is not a secret: it makes each challenge fresh, as WebAuthn requires.

## Support

The request and the approval run in the tests on this Mac (macOS aarch64), on the memory binding, with the grant tests
and the test authenticator of the passkey tests. The type cases are the documented descriptor and canonical forms
from the receipt, the largest descriptor and operation within the default limits, a value outside each kind (an IBAN
with a wrong check digit, an `http` URL, a URL with user information, a text with a bidirectional control or not in
NFC, a choice past its labels, and a missing value), a type of 17 fields, a label that fails the text check, and a
cost field that is not an amount. The request cases are two requests for identical operations, an operation over its
bound, lifetimes out of their bounds, a permission with no mark, and an instance at the end of its scope. The limit
cases are a request over `PENDING_MAX` and a request of another agent, the slot after a consumption and after the
expiry pass, two concurrent requests for the last free slot, and a request after a restore. The approval cases are an
assertion for another instance with an identical operation, a second approval, an assertion with no user
verification, a passkey of another account, an instance past its end, a revoked grant, a new policy version, an
approval over the share of its passkey, a restore, and a retirement of the algorithm of the passkey with and without a
time of compromise. The set cases are one assertion for a set of three whose operations commit once each, an
operation outside the set, an assertion for another set of identical operations or for a set with one more instance,
an instance denied before the approval of its set, the denial of a set, a restore between the approval and the last
operation, a page link over `PENDING_MAX` or with one instance twice, a set of two agents, and a set with the digest of
another instance. The consumption cases are a proposal with no consumption, a changed value, type, version, and
label, a replay, another agent, an approval past its end, a restore, a crash before the commit, a revocation, and a
change of the mark before the commit. The threshold cases are a cost at the threshold with no approval, a type with no
cost field, a cost over the threshold with no consumption, an approval of one cost for an operation of another cost,
and a charge that is not the cost of the operation. A test of the route set runs the same journey through
`POST /approvals` with a declared type, a value outside its kind, and a version that the site does not declare, and
approves a set of two from one page link. The approval component shows a set of two cards in Chrome, Firefox, and
Safari ([portable page cases](portable-core.md#the-page-cases)).

On 2026-12-01, before typed operations, a person ran the [operation approval
example](operation-approval-example.md) on this Mac (macOS 27.2.1) with a Touch ID passkey, in Brave 1.100.59 (Chromium 158), Firefox 161.0, and Chrome 158.0.8127. The Chrome bundle
updated from build 89 to build 107 during that run. In each browser, the approval committed and the payment served once.
Safari did not run: it omits the `__Host-session` cookie on HTTP.

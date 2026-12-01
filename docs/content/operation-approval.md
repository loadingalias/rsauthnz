# Approve one operation of an agent

A permission of a grant can require approval ([the approval mark](grants.md)). Then the agent asks its owner to
approve one exact operation, and the owner approves it with a passkey. Module `rsauthnz::approval` gives the
operations. This release gives the request, its pending instance, the approval with a passkey, and the check of the
approval. The consumption of the approval with the operation is not in this release.

## The model

1. The check of the request of the agent gives its scope (`authz::check_agent`). `scope.approval()` is
   `Approval::Required` for a permission with the mark.
2. The agent gives a canonical description of the operation, which your application defines, such as the canonical
   JSON of a deploy. The library makes a **pending instance**: a random identity of 16 bytes, a random nonce of 32
   bytes, and the complete request. One commit writes it.
3. The **challenge** of the WebAuthn assertion of the owner is a SHA-256 digest of the instance identity, the nonce,
   and the complete request. So two requests with identical descriptions get different challenges, and an assertion
   for one instance cannot approve another.
4. The owner approves with a passkey assertion with user verification over the challenge. One commit consumes the
   pending instance and records a one-use **approval** of its digest, with the algorithm of the passkey and the time of
   the approval. The receipt (`Approved`) binds the instance identity, the nonce, and the digest.

The complete request names the grant (the authority, the agent, its owner, and the revision of the grant), the
audience of the credential of the agent, the action on the resource, the end of the instance, and the description.

WebAuthn does not show the operation to the person: your approval page does. The guarantee is that the signed digest
is the digest of the operation that executes, not that the person read it. Show the description in full, in a form
that a person can read.

## Ask for an approval

1. Check the request of the agent for the action on the resource: `let scope = authz::check_agent(...)`. When
   `scope.approval()` is `Approval::Required`, the operation needs an approval.
2. Write the canonical description of the operation: the same bytes for the same operation, at most
   `DESCRIPTION_BYTES_MAX` (4,096) bytes. For example, JSON with its members in a fixed order and no spaces:

   ```json
   {"deploy":"repo-x","ref":"v2.1.0","to":"production"}
   ```

3. Propose the instance, and commit it:

   ```rust
   use rsauthnz::approval::Approvals;

   let approvals = Approvals::new(grants.clone());
   let (proposal, plan, instance) =
       approvals.request(&scope, description, Duration::from_secs(120), now, &mut random)?;
   // Commit the proposal with the plan. The instance serves only after the accepted commit.
   ```

   The lifetime is at most `LIFETIME_MAX` (5 minutes). The instance ends at the earlier of `now` plus the lifetime and
   the end of the scope. The proposal reads the identity of the agent, its grant, and the policy version of the scope,
   so a revocation or a change of the grant before the commit refuses it. Its audit names the agent as the actor, its
   owner, and the action `rsauthnz:approval.request`.
4. Send the owner to your approval page with the text of the instance identity, `instance.id.text()`.

## Approve with a passkey

1. Read the instance on the approval page: `approvals.instance(store, &InstanceId::parse(text)?, now).await?`.
2. Show `instance.request.description` in full, with the agent and the action on the resource. Use
   `instance.challenge()` as the challenge of the WebAuthn assertion of the owner, with `userVerification` set to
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

## Check an approval

Before the operation runs, read its approval: `approvals.approved(store, &id, now).await?`. It gives the `Approved`
receipt: `approved.instance` with the complete request, `approved.digest`, `approved.algorithm`, and
`approved.approved`, the time of the approval. The check reads the retired set of the authority in the same store
call. An approval whose passkey has a retired algorithm refuses with `Error::Retired`, unless the retirement names a
time of compromise after the approval ([Retire a broken algorithm](algorithm-retirement.md)).

## Calculate a challenge again

An auditor with the description and the fields of the instance calculates the challenge again:

```rust
use rsauthnz::approval::{self, Request};

let request = Request { authority, agent, owner, revision, audience, action, resource, expires, description };
let challenge = approval::challenge(&id, &nonce, &request.form());
```

`request.form()` is the canonical CBOR array `["rsauthnz.approval.request.1", authority, agent, owner, revision,
audience, action, resource, expires, description]`, with `expires` in whole seconds since the Unix epoch. The
challenge is the SHA-256 digest of the canonical CBOR array `["rsauthnz.approval.challenge.1", id, nonce, request]`.
`Request::parse(form)` reads the form again.

## Operations

| Operation | Result |
| --- | --- |
| `Approvals::new(grants)` | The approvals of the grants of one authority |
| `approvals.request(&scope, description, lifetime, now, random)` | `(Proposal, Plan, Instance)`: the pending instance and the proposal that writes it |
| `approvals.instance(store, &id, now)` | The pending `Instance` of the identity, for the approval page. One keyed read |
| `instance.challenge()`, `approval::challenge(&id, &nonce, &form)` | The 32 bytes of the WebAuthn challenge |
| `approvals.approve(store, &rp, &id, &assertion, &policy, now, &mut driver)` | `(Proposal, Plan, Approved)`: the approval and the proposal that consumes the instance |
| `approvals.approved(store, &id, now)` | The `Approved` receipt of the instance, after the check of the retired set. One read of two keys |
| `instance.id`, `instance.nonce`, `instance.request` | The identity, the nonce, and the complete `Request` |
| `InstanceId::parse(text)`, `id.text()` | The identity and its base64url text of 22 characters |
| `request.form()`, `Request::parse(form)` | The canonical form of a request, and its fields |

The checks of the bounds come first, before any digest or commit.

## Errors

Each `approval::Error` implements `transition::Recover`, so `?` gives a `rsauthnz_http::Problem`.

| Error | Cause | Recovery |
| --- | --- | --- |
| `Error::NotRequired` | The permission of the scope has no approval mark | Run the operation with its scope |
| `Error::Description` | The description is empty or longer than `DESCRIPTION_BYTES_MAX` (4,096) bytes | Refuse |
| `Error::Lifetime` | The lifetime is zero or longer than `LIFETIME_MAX` (5 minutes) | Refuse |
| `Error::Form` | The bytes are not the canonical form of a request | Refuse |
| `Error::Instance` | No pending instance has the identity: no commit wrote it, its approval consumed it, or a restore ended it. Also a text that is not of its form | The agent asks again |
| `Error::Expired` | The end of the instance, of the approval, or of the scope passed | The agent asks again |
| `Error::Approval` | The store holds no approval of the instance: it is still pending, its consumption ended it, or a restore ended it | The agent asks again |
| `Error::Passkey` | The assertion refuses: `passkey::Error::Challenge` for an assertion over another challenge, also of another instance with an identical description, and `passkey::Error::UserVerification` with no user verification | Follow its recovery |
| `Error::Owner` | The passkey is of another account than the owner of the instance | Refuse |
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
  most 5 minutes. Expiry removes it.
- The nonce is not a secret: it makes each challenge fresh, as WebAuthn requires.

## Support

The request and the approval run in the tests on this Mac (macOS aarch64), on the memory binding, with the grant tests
and the test authenticator of the passkey tests. The request cases are two requests with identical descriptions, the
calculation of the challenge from the fields and the description, a description over its bound and an empty one,
lifetimes out of their bounds, a permission with no mark, and an instance at the end of its scope. The approval cases
are an assertion for another instance with an identical description, a second approval, an assertion with no user
verification, a passkey of another account, an instance past its end, a revoked grant, a restore, and a retirement of
the algorithm of the passkey with and without a time of compromise. No real browser or authenticator ran an approval.

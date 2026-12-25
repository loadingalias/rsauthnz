# Enroll an agent

An agent enrolls its own key, and its human owner approves the enrollment in a browser with a passkey. The result is
an agent identity: the agent identifier, the account of its owner, and the public key of the agent. The agent never
receives the session or a credential of its owner, and no value from the agent names its owner. Module
`rsauthnz::agent` gives the operations, and `rsauthnz-http` gives the check of the routes of the agent.

An enrolled agent has no access yet. A grant gives it access to named resource actions until a deadline ([Grant an
agent access](grants.md)), and the agent then gets a credential of its grant with a proof of its key
([Get an agent credential](grants.md#get-an-agent-credential)).

For a site, start with [Give an agent access](quickstart.md#give-an-agent-access): one `Auth` and its route set run
the loopback route, the workload route, the pairing route, and the approval of the owner. This page gives the explicit
path, on the same mechanisms.

## Choose a route

A user code that an agent shows is a cross-device flow ([RFC 10027](https://www.rfc-editor.org/info/rfc10027)). An
attacker can start a request and send its code to a person, who then approves the key of the attacker. The name of the
agent and the fingerprint of its key do not let the person see this. So each agent uses the strongest route that it
can use:

| Route | Use it for | What binds the agent to its owner |
| --- | --- | --- |
| Loopback | An agent on the computer of its owner, such as a desktop agent | The browser of the owner brings a one-use redirect code to the loopback address of the agent ([Enroll a local agent](#enroll-a-local-agent-with-a-loopback-address)) |
| Workload | A hosted agent with a workload identity, such as a job in a cluster | The approval page shows the verified workload first ([Bootstrap a hosted agent](#bootstrap-a-hosted-agent-from-its-workload)). For a job with a new key in each run, such as a CI workflow, the owner approves the workload one time ([Approve a workload once](#approve-a-workload-once)) |
| Pairing | Each other remote agent. This is the default | The owner makes a pairing code and copies it into the agent ([Pair a remote agent](#pair-a-remote-agent)) |
| Agent-shown code | Only an agent that cannot take input, after the application turns it on | The owner gives the code that the agent shows, and declines a request that they did not start ([Enroll with the user code](#enroll-with-the-user-code)) |

An attacker cannot start a pairing: to get a code, the attacker must ask the owner for a secret that the page tells the
owner to keep. `Agents::new(authority, limits)` takes `Remote::Pairing`: a request with no loopback address and no
workload refuses with `Error::ShownCode`. `agents.with_remote(Remote::ShownCode)` turns on the agent-shown code.

On each route, the new identity has no access until its owner grants it. The commit that binds an identity also writes
its entry under its owner, so the active-access page lists the new agent with no access
([The active-access page](grants.md#the-active-access-page)). `request.route()` and `listed.route` name the `Route`.

## The model

On the loopback, workload, and agent-shown code routes, the enrollment has the shape of OAuth device authorization
([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)). It has three commits:

1. **Request.** The agent sends its public key and a name. The commit writes an enrollment request. The agent gets its
   agent identifier, a user code such as `WDJB-MJHT`, and a secret device code.
2. **Approval.** The human signs in on the approval page, gives the user code, and compares the key fingerprint with
   the fingerprint on the screen of the agent. The approval needs a fresh user verification. The commit writes the
   account of the human into the request.
3. **Finish.** The agent sends its user code and its device code. One commit consumes the request and writes the agent
   identity, with the account of the approval as its owner.

A local agent can give a loopback address, such as `http://127.0.0.1:49152/agent`. After the approval, the browser of
the human goes to that address with a one-use redirect code, and the agent finishes only with that code. A human who
approves the request of a remote agent by mistake then binds no key: the remote agent never gets the redirect code.

A hosted agent can give the identity of its workload in its request, in place of a pasted secret: a SPIFFE JWT-SVID,
a cloud identity token, or a workload credential of rsauthnz. The request keeps the verified workload, and the approval
page shows it. The workload names no owner: the human still approves, and the owner comes only from the approval.

After the enrollment, the agent rotates its key with signatures by its current key and by its new key. Only its
owner revokes it. No operation changes the owner of an identity: the owner revokes it, and a new enrollment gives a
new agent identifier.

A pairing has two commits. The owner makes an offer with a fresh user verification, and the offer gives a pairing
code. The agent sends its key, its name, and the code, and one commit consumes the offer and writes the agent identity,
with the account of the offer as its owner.

An agent identity is not an authority anchor. A restore ends each pending request and offer, and a restore from a
snapshot before an enrollment loses the identity. The agent then enrolls again. The restore journal keeps each rotation and each
revocation, so no restore gives a revoked identity or an earlier key again.

## Before you start

- A passkey site with browser sessions ([Keep a browser session](sessions.md)), so that the approval page has a fresh
  user verification ([Fresh user verification](accounts.md#fresh-user-verification)).
- A commit driver on a storage binding ([Storage contract](storage.md)).
- An `Agents` value: `Agents::new(authority, limits)`. The authority separates the records of two sites in one store,
  and its namespace is the namespace of each agent identifier.
- For pairing, a pairing key: `agents.with_pairing(key)`, 32 bytes that the server derives from a secret of the site,
  apart from each other key. `Auth` derives it from its site secret with HKDF-SHA256. A new key ends each open offer.
- An agent key in custody: a composite ML-DSA-65 + ECDSA P-256 key of 2,017 bytes, from
  `custody.enroll(id, Algorithm::MlDsa65EcdsaP256, random).await` ([Hold keys in custody](custody.md)).

## Enroll with the user code

The steps of this section serve each request route. A request with no loopback address and no workload is the
agent-shown code: it needs `Remote::ShownCode`. Its approval page gives the time and the route of the request, asks
whether the person started the request on another device, and gives decline the same weight as approve.

1. The agent stores its key in custody, then sends the enrollment body to the request route:

   ```json
   {"name":"build-agent","key":"<base64url of the 2,017-byte public key>"}
   ```

   The route reads the body with `rsauthnz_http::machine_json(&request, agent::BODY_BYTES_MAX)` and
   `agent::Enrollment::parse(body)`. It calls `agents.enroll(&enrollment.key, &enrollment.name, None, None, grant,
   now, random)`, and commits the proposal with its plan. `grant` is `None`, or the first grant that the agent asks for
   ([Ask for a first grant](#ask-for-a-first-grant)). The name has 1 to `NAME_BYTES_MAX` (64) bytes and passes the
   [text check](parser-limits.md#text-shown-to-a-person). The approval page shows it next to the key fingerprint, so it cannot hold a
   bidirectional control that reorders the text around it.
2. The artifact of the accepted commit is the 32 bytes of the device code: `DeviceCode::from_bytes(bytes)`. The route
   answers with `rsauthnz_http::json(started.json(&device, "https://app.example/agent"))`:

   ```json
   {"agent":"acme:<22 base64url characters>","user_code":"WDJB-MJHT","device_code":"<base64url>",
    "verification_uri":"https://app.example/agent","verification_uri_complete":"https://app.example/agent?code=WDJB-MJHT",
    "expires_in":600,"interval":5}
   ```

   The agent keeps the device code secret, and keeps its agent identifier. The request ends after
   `ENROLLMENT_LIFETIME` (10 minutes).
3. The agent shows the user code, the address of the approval page, and the SHA-256 digest of its public key.
4. The human signs in on the approval page and gives the code. The page reads it with `UserCode::parse(text)`, and
   calls `agents.request(store, &access, &code, now, random)` with the `Access` of the session check. The call gives
   `(proposal, plan, checked)`. Commit the proposal and its plan, then call `checked.release(&outcome)`:
   - `Some(request)`: show `request.name` as text, never as markup, and `request.fingerprint`. The human compares the
     fingerprint with the one on the screen of the agent.
   - `None`: the code is wrong, or the commit did not accept. Show nothing of the request, and ask the human to give
     the code again. A wrong code counts against the bound.
5. To approve, get a fresh user verification with `Fresh::check(&access, max_age, now)`, and call
   `agents.approve(store, &fresh, &code, grant, now, random)`. `grant` is `None`, or the first grant that the owner
   decided ([Ask for a first grant](#ask-for-a-first-grant)). Commit its proposal and plan as in step 4. `checked.release(&outcome)`
   gives `Some(loopback)` when the approval committed, and `None` for a wrong code or another outcome.

   To decline, call `agents.decline(store, &access, &code, now, random)`, and commit as in step 4.
   `checked.release(&outcome)` gives `Some(())` when the decline committed. The request then ends, so a later
   approval and the finish refuse with `Error::Request`. A decline needs no fresh user verification.
6. The agent sends its finish body to the finish route every `interval` seconds:

   ```json
   {"user_code":"WDJB-MJHT","device_code":"<base64url>"}
   ```

   The route reads it with `machine_json` and `agent::Finish::parse(body)`, and calls
   `agents.finish(store, &finish.code, &finish.device, finish.redirect.as_ref(), now, operation)`:
   - `Status::Waiting`: answer with `rsauthnz_http::waiting()`, which is `202 Accepted` with `Retry-After: 5` and
     `{"interval":5}`. Nothing commits.
   - `Status::Approved(proposal, plan)`: commit it. Then read the identity with `agents.identity(store, &agent)`, and
     answer with `rsauthnz_http::json(identity.json())`: `{"agent":"acme:…","owner":"acme:alice","generation":1}`.
     The agent keeps the generation of its key for its next rotation.

`agents.identity(store, &agent)` gives the current `Identity`: `agent`, `owner`, `holder`, `name`, `workload`, `created`,
the `generation` of the key, and the `version` of its record. Each check of a request of the agent reads it, so a key that no enrollment bound refuses.

## Ask for a first grant

An enrollment request can name the first grant of the agent, with a reason. Then one approval binds the agent and
issues the grant: the finish writes the identity and the grant in one commit, so the first credential works with no
second approval.

1. The agent adds `"deadline"`, `"permissions"`, and `"reason"` to its enrollment body, in the form of
   [a grant](grants.md#issue-a-grant). The reason has at most 512 bytes and passes the
   [text check](parser-limits.md#text-shown-to-a-person). With the route set, the audience is the site.
2. The review shows `request.grant`: the reason, the deadline, and the permissions. Show the reason as text.
3. The owner approves the request, or a narrower grant. `grants.decide(store, owner, &draft, &policy, now)` keeps
   the permissions that the owner holds now, under the current policy version. `agents.approve(store, &fresh, &code,
   Some(&decided), now, random)` refuses with `Error::Wider` for a grant that names an audience or a permission that the
   request does not name, or a later deadline. With the route set, `POST /agents/approve` takes `"deadline"` and
   `"permissions"`.
4. The finish writes the identity and the grant together. It reads the policy version and each record that the
   decision read, as an issue does. A change of either between the approval and the finish makes the finish conflict,
   and it writes neither: decline the request, and the agent asks again.

A pairing offer can carry a first grant too: `agents.offer(&fresh, Some(&decided), now, random)`, or
`POST /agents/offer` with `{"deadline","permissions"}`. The pairing then writes the identity and the grant together.
An enrolled agent with no grant asks with a [grant request](grants.md#let-an-agent-ask-for-a-grant).

## Enroll a local agent with a loopback address

A local agent also starts a listener on the loopback interface, and gives its address in the enrollment body:

```json
{"name":"desktop-agent","key":"<base64url>","loopback":"http://127.0.0.1:49152/agent"}
```

1. The agent opens `verification_uri_complete` in the browser of the human, so the human does not type the code.
2. The approval page shows `request.loopback`. After the approval of step 5 commits, `checked.release(&outcome)` gives
   `Some(Some(loopback))`, and the artifact of the receipt is the 32 bytes of the redirect code:
   `RedirectCode::from_bytes(bytes)`. The page sends the browser to `loopback.redirect(&redirect)`, which is the loopback
   address with the query `code=` and the base64url of the code.
3. The listener of the agent reads the code, and the agent sends the finish body with it:

   ```json
   {"user_code":"WDJB-MJHT","device_code":"<base64url>","redirect_code":"<base64url>"}
   ```

[Run the native agent example](native-agent-example.md) shows this route with a ward agent of a health record.

A loopback address is `http://127.0.0.1:<port>/<path>` or `http://[::1]:<port>/<path>`, with at most
`LOOPBACK_BYTES_MAX` (128) bytes. The path has only letters, digits, `-`, `.`, `_`, `~`, and `/`, so it has no query
and no fragment. The name `localhost` refuses, because a resolver can give another address. The redirect code alone
admits nothing: the finish also needs the device code.

## Bootstrap a hosted agent from its workload

A hosted agent, such as a job in a cluster, proves the identity of its workload in its request. The human approves as
in [Enroll with the user code](#enroll-with-the-user-code), and sees the verified workload on the approval page.

### Serve the workload route through `Auth`

On the short path, `Auth` checks the workload, and `POST /agents/enroll` takes the body of
[Request with a token](#request-with-a-token) or of [Request with a workload credential](#request-with-a-workload-credential).

1. Make each `Platform` as in [Configure a platform](#configure-a-platform), and give it to the builder with a fetch of
   its key set: `Auth::builder(…).platform(platform, fetch)`. The issuer of a token selects its platform: `iss`, or
   the trust domain of `sub` for a JWT-SVID. Give one platform for each issuer.
2. For workload credentials of rsauthnz, give the trust of the snapshots of the workload authority, the issuer of the
   credentials, and the audience of the site: `.workloads(trust, issuer, audience, fetch)`
   ([Verify with a snapshot](trust-snapshots.md#verify-with-a-snapshot)). The same authority serves the assertion keys
   of a [backend](sessions.md#check-in-a-backend-in-another-process), with a credential for the assertion audience.
3. Write each `fetch` as a function that gives a future of `Option<Vec<u8>>`: the complete body that the host fetched
   over TLS, within its own body limit and deadline, or `None` for a failure. Fetch from the address that you configure
   for the issuer, never from an address in a token. Log the failure in the fetch, because `Auth` sees only `None`.

```rust
/// The JWT bundle of the trust domain from the address that you configure, with your HTTP client over TLS, its body
/// limit, and its deadline. `None` for a failure.
async fn bundle() -> Option<Vec<u8>> {
    // …
}

let auth = Auth::builder("https://app.example", "Example")
    .platform(platform, bundle)
    .build(store, &*custody, clock)
    .await?;
```

`Auth` fetches only in a request that finds the key set or the snapshot due: with none installed, and after half of the
maximum age of the installed one. One fetch runs at a time, and after a failure, the next waits for the retry time of
the `Freshness`. So a flood of requests makes no flood of fetches. A body that does not install keeps the installed
value, and counts as a failed fetch. While the key set or the snapshot does not serve, the route answers `503` with
`Retry-After: 1` and `{"recovery":"restart"}`: the agent asks again later. A token of an issuer with no platform, or a
credential with no workload authority, refuses with `auth::Error::Workload` and `403`.

`POST /agents/request` gives `"workload":{"issuer","subject"}` and `"route":"workload"` for the review page. Show the
workload first, and the name only as the claim of the agent.

### Configure a platform

A `Platform` is an outside issuer of workload identity tokens that the host trusts: its fetched key set, and the
binding of its tokens to the agent key.

1. Build the profile of the issuer with `jose::Profile::new(algorithm, kind, issuer, audience, limits)`:
   - For a SPIFFE trust domain, `kind` is `jose::Kind::Svid`, and `issuer` is the SPIFFE ID of the trust domain, such
     as `spiffe://prod.example`. `algorithm` is the algorithm of the keys of its JWT bundle, such as `Algorithm::Es256`.
   - For a cloud identity token, `kind` is `jose::Kind::Jwt`, and `issuer` is the `iss` of its tokens.
   - `audience` names the enrollment of this authority, such as `https://app.example/agent`.
2. Build `trust::KeySet::new(profile, freshness)`, and refresh it with the key set of the issuer
   ([Refresh the key set of an outside issuer](trust-snapshots.md#refresh-the-key-set-of-an-outside-issuer)).
3. Select the binding:
   - `Binding::Key`: the audience of a token is the audience of the platform, `#`, and the base64url of the SHA-256
     digest of the agent key. A stolen token then labels only the key that it names. Use it when the platform gives a
     token for an audience that the caller names, as SPIRE, the metadata server of Google Cloud, and GitHub Actions do.
   - `Binding::Bearer`: the audience of a token is the audience of the platform. A stolen token labels each key until
     the token ends. Use it only for a platform that fixes the audience, such as a managed identity of Azure or a
     projected service account token of Kubernetes. It serves no [approval of each run](#approve-a-workload-once).
4. Make the platform: `Platform { keys, binding }`. On the explicit path, a host with more than one platform selects
   the platform of a request itself, for example by the route of the request. `Auth` selects it by the issuer of the
   token.

### Request with a token

1. The agent stores its key in custody. It asks its platform for a token with the audience
   `binding.audience(audience, &key)`, then sends the token in the enrollment body:

   ```json
   {"name":"builder","key":"<base64url of the 2,017-byte public key>","token":"<the compact JWT>"}
   ```

2. `Enrollment::parse(body)` gives `enrollment.bootstrap` as `Some(Bootstrap::Token(token))`. The route calls
   `platform.verify(&token, &enrollment.key, now)`, which gives the `Workload`. Then it calls
   `agents.enroll(&enrollment.key, &enrollment.name, None, Some(&workload), now, random)`, and continues with step 2
   of [Enroll with the user code](#enroll-with-the-user-code).
3. The approval page shows `request.workload` with the name and the fingerprint: `workload.issuer()` and
   `workload.subject()`, as text.

`platform.verify` checks the token with the fresh key set, for the audience of the binding. The workload is the issuer
of the profile and the `sub` of the token. For a JWT-SVID, `sub` is a SPIFFE ID with a path in the trust domain, and
`iss` is not read. Each other claim gives nothing, also a claim that names a person, such as `email` or `owner`.

### Request with a workload credential

A workload with a workload credential of rsauthnz ([Issue and manage workload credentials](workload.md)) gives the credential and
a proof by its registered key.

1. The credential has the audience of this authority. The workload signs a proof with its registered key:
   `credential::ProofDraft::new(&registered, credential, &audience, &Workload::challenge(&key), now)`. The challenge
   binds the SHA-256 digest of the agent key, so the proof starts the enrollment of that key only.
2. The agent sends the base64url of both:

   ```json
   {"name":"builder","key":"<base64url>","credential":"<base64url>","proof":"<base64url>"}
   ```

3. `enrollment.bootstrap` is `Some(Bootstrap::Credential { credential, proof })`. The route takes the fresh `View` of
   a trust snapshot ([Verify with a snapshot](trust-snapshots.md#verify-with-a-snapshot)) and the profile
   `view.issuer(&issuer)` with `issuer.profile(&audience, limits)`. It calls
   `Workload::credential(&view, &profile, &credential, &proof, &enrollment.key, now)` for the `Workload`, and enrolls
   as in [Request with a token](#request-with-a-token).

`Workload::credential` refuses a credential that a rotation, a recovery, or a revocation in the snapshot ended. The
workload is the authority of the credential and its workload identifier.

## Approve a workload once

A CI job makes a new key in each run. Its owner approves the workload one time, in place of each key: the issuer, the
subject, and named claims of its tokens, with a grant and its deadline. Each run then gets a credential for its own key
with no prompt, never wider than the grant. A token of another workload refuses.

This example lets the release workflow of a GitHub repository publish packages.

1. Give the platform to the `Auth` with `Binding::Key` ([Configure a platform](#configure-a-platform)). The issuer of
   GitHub Actions is `https://token.actions.githubusercontent.com`, with `Algorithm::Rs256`. Its key set is at
   `https://token.actions.githubusercontent.com/.well-known/jwks`.
2. The owner approves the workload on your page, after a recent sign-in:

   ```js
   import { approveWorkload } from "/rsauthnz.js";

   const { agent } = await approveWorkload({
     name: "release",
     issuer: "https://token.actions.githubusercontent.com",
     subject: "repo:octo/app:environment:release",
     claims: { repository_id: "456789", workflow_ref: "octo/app/.github/workflows/release.yml@*" },
     permissions: [{ resource: "app:packages", action: "app:package.publish" }],
     deadline: new Date(Date.now() + 90 * 86_400_000),
   });
   ```

3. The owner puts `agent` into the workflow. It is no secret: it gives nothing without a token of the workload.
4. Give the job the permission `id-token: write` and the environment `release`.
5. In each run, your program makes a new key. It asks GitHub for a token with the audience
   `Binding::Key.audience(audience, &key)`: a `GET` of `$ACTIONS_ID_TOKEN_REQUEST_URL&audience=<percent-encoded audience>`
   with the header `Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN`. The member `value` of the answer is the token.
6. The program sends the request of [Get an agent credential](grants.md#get-an-agent-credential) with two more members:
   `"key"`, the base64url of its 2,017-byte public key, and `"token"`, the compact JWT. The key signs the proof.
7. The program signs each request with its key, as each agent does ([Sign the requests of an
   agent](http-signatures.md)). For a new credential at `renew_at`, it asks for a new token.

### Name the workload

A token must have the exact subject and the exact text of each claim. Each claim is a string, and an approval has at
most `CLAIMS_MAX` (8) of them. A text that ends in `*` names each text with that start, because a platform puts the
branch or the tag at the end. The start has two parts or more, each with a `:`, `/`, or `@` at its end. So `octo/app*`
refuses, because it also names `octo/app-other`. `repo:*` refuses, because it names each repository of GitHub.

For GitHub Actions, name these three:

- **An environment with a protection rule.** Each person who can push a branch can change the workflow file on that
  branch. The protection rule decides which branches and tags get the environment.
- **The workflow file**, with `workflow_ref`. Without it, each workflow of the repository that gets the environment also
  gets a credential. For a reusable workflow, `job_workflow_ref` names its file.
- **The identifier of the repository**, with `repository_id`. Another person can take the name of a deleted account and
  make a repository with the same subject. A repository made after 15 July 2026 has the identifiers in its subject, such
  as `repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main`.

For SPIFFE, the issuer is the SPIFFE ID of the trust domain, and the subject is the SPIFFE ID of the workload.

### Change or end the approval

The approval is one agent with one grant, and a budget of the grant counts its runs together. `agents()` gives the
agent with its `workload` and the claims, and with no `fingerprint`. Change the permissions or the deadline with
`grant(agent, permissions, deadline)`, and end each run with `revokeAgent(agent)`, as for each other agent. To approve
another workload, make a new approval, and revoke the earlier agent.

In process, call `auth.agent_workload(&access, &standing)` with an `agent::Standing`. On the explicit path, commit the
proposal of `agents.workload(store, &fresh, &standing, &policy, now, random, &mut driver)`. Check the token of a run with
`platform.attest(&token, &key, now)`, and give its `Run` to `body.request(Some(&run))`.

An agent of an approved workload has no key of its own. So it has no rotation, no child agent, no offline grant, and no
[request for a grant](grants.md#let-an-agent-ask-for-a-grant). Its audit records name the agent, not the run.

### Correct a run that refuses

| Answer of `POST /agents/credential` | Cause | Correction |
| --- | --- | --- |
| `403` with the type `#workload-mismatch` | The subject or a claim of the token is another one | Compare the claims of the token with the approval |
| `403` with the type `#grant-ended` | The deadline of the grant passed, or its owner revoked it | The owner gives a new grant |
| `403` with no type | The token ended, or it names another key or audience. Or the proof is not of the key, or the owner revoked the agent | Ask for a new token for the key of the run |
| `503` with `Retry-After: 1` | The key set of the platform does not serve now | Send the request again later |

## Pair a remote agent

1. On a page of the owner, get a fresh user verification with `Fresh::check(&access, max_age, now)`, and call
   `agents.offer(&fresh, grant, now, random)`, with `grant` `None` or a first grant
   ([Ask for a first grant](#ask-for-a-first-grant)). Commit the proposal and its plan. The artifact of the accepted commit is the
   text of the pairing code, such as `pair_3f9a08c17d2e55b0c4a91e63f0872b5d`: `pair_` and the 32 hexadecimal digits
   of 128 random bits. Show it once, and tell the owner to give it only to their own agent. The offer ends after
   `PAIRING_LIFETIME` (10 minutes).
2. The owner copies the code into the agent. The agent stores its key in custody, then sends its pairing body:

   ```json
   {"code":"pair_3f9a08c17d2e55b0c4a91e63f0872b5d","key":"<base64url of the 2,017-byte public key>","name":"build-agent"}
   ```

3. The route reads it with `machine_json` and `agent::Pairing::parse(body)`, and calls
   `agents.pair(store, &pairing, now)`. The name follows the rule of an enrollment request, and a refused name consumes
   no code. It gives `(proposal, plan, identity)`. Commit the proposal and its plan: one
   commit consumes the offer, and writes the identity and its entry under the owner. Then answer with
   `rsauthnz_http::json(identity.json())`: `{"agent":"acme:…","owner":"acme:alice","generation":1}`.

The store keeps only the keyed BLAKE3 digest of the code, as the key of the offer. So a dump of the store gives no code,
and a writer of the store with no pairing key cannot make an offer whose code it knows. `PairingCode::parse` takes the
code in either case, with spaces and line breaks around it. Send the code only in a request body, never in an address:
an address goes into logs and the history of a browser. `Debug` shows no code.

The operation identity and the agent identifier of a pairing are keyed digests of the code and of the agent key. So the
server looks up a lost reply of the commit itself, and the agent reads its identity with the same body after a lost
answer ([Lost responses and restore](#lost-responses-and-restore)).

## Rotate the key of an agent

A rotation replaces the key of an agent identity. The owner, the name, the workload, the time of creation, and the
grant ([Grant an agent access](grants.md)) stay.
It needs a signature by the current key and by the new key, so a party with only one of the keys cannot rotate.

1. The agent stores the new key in custody. It makes the statement
   `Rotation::statement(&agent, &current_key, &new_key, generation)` with the generation of its current key: 1 after
   the enrollment, and the value of the last rotation answer after a rotation.
2. The agent signs the statement with the current key and with the new key, and sends the rotation body:

   ```json
   {"agent":"acme:<22 base64url characters>","key":"<base64url of the new public key>",
    "old_signature":"<base64url>","new_signature":"<base64url>"}
   ```

3. The route reads it with `machine_json` and `agent::Rotation::parse(body)`, and calls
   `agents.rotate(store, &rotation, now, operation)`. Commit the proposal with its plan. The plan names the identity
   as replaced, so the restore journal ends its earlier version.
4. After the commit, the route reads the identity with `agents.identity(store, &agent)`, and answers with
   `identity.json()`: `{"agent":"acme:…","owner":"acme:alice","generation":2}`.

The statement is the canonical CBOR form `["rsauthnz.agent.rotation.2", agent, old, new, generation]`, with the
SHA-256 digest of each key. Each rotation raises the generation, so a statement of an earlier generation never matches
again, also after a rotation back to an earlier key. After the commit, the old key cannot rotate, and
`agents.identity` gives the new key, so a check that reads the identity refuses the old key. A credential of the old
key refuses at the check of a request ([Check the request of an agent](authorization.md#check-the-request-of-an-agent)).
The audit of the rotation names the agent and, as a separate field, its owner.

## Revoke an agent

The owner revokes an agent from a signed-in session. A revocation only removes authority, so it needs no fresh user
verification.

1. Check the session of the owner, and call `agents.revoke(store, &access, &agent, now, random)` with its `Access`.
2. Commit the proposal and its plan. The commit ends the identity, its grant, and its entry under the owner at the
   versions that the proposal read.

After the commit, `agents.identity`, a rotation, and a second revocation refuse with `Error::NotEnrolled`. To end
each agent of the owner at once, use the [one stop](grants.md#stop-each-agent-at-once). The
proposal reads the session, so a revocation from a session that ended refuses at the commit. A revocation by another
human also refuses with `Error::NotEnrolled`, so the answer tells no other human that the agent exists.

## Change the owner of an agent

No operation changes the owner of an identity in place. The owner revokes the agent, and the agent enrolls again: the
new owner approves the new request. The new identity has a new agent identifier, and it can have the same key. The
audit records of the earlier commits keep the earlier owner, and the audit records of the new enrollment name the new
owner.

## The routes of the agent

The agent is no browser. `rsauthnz_http::machine_json` admits a request only with an unsafe method, with no `Origin`,
no `Sec-Fetch-Site`, and no `Cookie`, with `Content-Type: application/json`, and within its bound. A browser sends
`Origin` and `Sec-Fetch-Site` with each state change, and no script can remove them. Thus no page of any site can send
a request of an agent with the cookies of a human, and no route of an agent takes a session.

The JSON readers ignore each member that they do not name. A member such as `"owner"` names no owner.

An enrolled agent with an allowance in its grant also enrolls child agents on these routes, with the route `child` on
the active-access page ([Let an agent enroll child agents](grants.md#let-an-agent-enroll-child-agents)).

## Lost responses and restore

- **A lost response of a request.** The agent makes a new request. The earlier request ends unused.
- **A lost response of a check or an approval.** The server looks up the operation, and `checked.release` takes the
  receipt of the lookup. For a loopback request whose redirect code is lost, the agent makes a new request.
- **A lost response of an offer.** Make a new offer. The receipt of a lookup has no code, and the earlier offer ends
  unused.
- **A lost response of a pairing.** The server looks up the operation itself. When the answer to the agent is lost,
  the agent sends the same body to the lookup: `agents.paired(store, &pairing)` gives the identity, and
  `Error::NotEnrolled` shows that the pairing did not commit. A second submit of the code refuses with `Error::Offer`.
- **A lost response of a finish.** The agent reads its identity: `agents.identity(store, &agent)` with the agent
  identifier of step 2. `Error::NotEnrolled` shows that the finish did not commit.
- **A lost response of a rotation.** The agent sends the same body again. `Error::Rotated` shows that the rotation
  committed: the new key is current, and the generation is one more.
- **A lost response of a revocation.** The server looks up the operation. A new revocation refuses with
  `Error::NotEnrolled` when the earlier one committed.
- **A restore.** A restore ends each pending request and offer: a finish refuses with `Error::Request`, and a pairing
  with `Error::Offer`. A restore from a snapshot
  before a finish loses the identity: `agents.identity` refuses with `Error::NotEnrolled`, and the agent enrolls
  again. A restore from a snapshot before a rotation or a revocation gives no identity: the journal ends the version
  of the snapshot, so neither the earlier key nor the revoked identity serves again. The agent enrolls again.

## Operations

| Operation | Side | Result |
| --- | --- | --- |
| `Agents::new(authority, limits)` | Server | The enrollment of agents under one authority, with `Remote::Pairing` |
| `agents.with_remote(remote)`, `agents.with_pairing(key)` | Server | The agents with `Remote::ShownCode`, and with the key of the pairing codes |
| `agents.offer(&fresh, now, random)` | Server | `(Proposal, Plan)` of a pairing offer. The receipt gives the text of the `PairingCode` |
| `Pairing::parse(json)`, `PairingCode::parse(text)` | Server | The pairing body of an agent, and a pairing code. `Debug` shows no code |
| `agents.pair(store, &pairing, now)` | Server | `(Proposal, Plan, Identity)` of the pairing |
| `agents.paired(store, &pairing)` | Server | The `Identity` of a pairing, after a lost answer. It commits nothing |
| `agents.decline(store, &access, &code, now, random)` | Server | `(Proposal, Plan, Checked<()>)` that ends the request |
| `request.route()` | Server | The `Route` of the request, for the approval page |
| `agents.enroll(&key, name, loopback, workload, now, random)` | Server | `(Proposal, Plan, Started)`. `started.code` and `started.agent` at once. The receipt gives the 32 bytes of the `DeviceCode` |
| `agents.request(store, &access, &code, now, random)` | Server | `(Proposal, Plan, Checked<Request>)`. The `Request` has `agent`, `name`, `fingerprint`, `loopback`, `workload`, `created`, `ends`, and `approved` |
| `agents.approve(store, &fresh, &code, now, random)` | Server | `(Proposal, Plan, Checked<Option<Loopback>>)`. For a loopback request, the receipt gives the 32 bytes of the `RedirectCode` |
| `checked.release(&outcome)` | Server | The answer of a right code from the accepted commit of its check, also after a lookup. `None` for a wrong code and each other outcome |
| `agents.finish(store, &code, &device, redirect, now, operation)` | Server | `Status::Waiting`, or `Status::Approved(proposal, plan)` |
| `agents.identity(store, &agent)` | Server | The current `Identity` of the agent |
| `Rotation::statement(&agent, &old, &new, generation)` | Agent | The statement that the current key and the new key sign |
| `Rotation::parse(json)`, `agents.rotate(store, &rotation, now, operation)` | Server | The rotation body, and `(Proposal, Plan)` of the rotation |
| `agents.revoke(store, &access, &agent, now, random)` | Server | `(Proposal, Plan)` of the revocation by the owner |
| `Enrollment::parse(json)`, `Finish::parse(json)` | Server | The bodies of the agent. `enrollment.bootstrap` holds the workload identity of a hosted agent. `Debug` shows no token |
| `Platform { keys, binding }`, `platform.verify(&token, &key, now)` | Server | The `Workload` of a token of a configured platform |
| `Workload::credential(&view, &profile, &credential, &proof, &key, now)` | Server | The `Workload` of a workload credential of rsauthnz |
| `agents.workload(store, &fresh, &standing, &policy, now, random, &mut driver)`, `auth.agent_workload(&access, &standing)` | Server | `(Proposal, Plan, Grant)` of the [approval of a workload](#approve-a-workload-once) for each of its runs, or the committed grant |
| `platform.attest(&token, &key, now)` | Server | The `Run` of an approved workload, for its credential request |
| `binding.audience(audience, &key)`, `Workload::challenge(&key)` | Agent | The audience of a token, and the challenge of a proof, for the agent key |
| `workload.issuer()`, `workload.subject()`, `workload.claims()` | Server | The verified workload, for the approval page. Only an approved workload has claims |
| `started.json(&device, verification)`, `identity.json()` | Server | The JSON answers to the agent |
| `UserCode::parse(text)`, `code.text()` | Both | The user code, and its text |
| `DeviceCode::from_bytes(bytes)`, `RedirectCode::from_bytes(bytes)`, `as_bytes()` | Both | The codes, and their bytes. `Debug` shows no code |
| `Loopback::parse(text)`, `loopback.redirect(&code)` | Both | The loopback address, and the address of the redirect |
| `rsauthnz_http::machine_json(&request, bytes_max)`, `rsauthnz_http::waiting()` | Server | The check of a request of an agent, and the answer to a finish that waits |

A request, a check, an approval, a decline, and a finish each read the request with one keyed lookup. An offer computes
one keyed hash and commits. A pairing computes three keyed hashes, reads the offer and the account revision of the
owner, and commits. A lookup of a pairing reads the identity. A rotation and a
revocation each read the identity with one keyed lookup and commit. A rotation also checks two composite signatures. A check and an approval
also commit. A finish of an approved
request also reads the account revision of the approval, so a recovery of the account between the approval and the
finish stops the finish. An identity read is one keyed lookup.

## Errors

Each `agent::Error` implements `transition::Recover`, so `?` gives a `rsauthnz_http::Problem`.

| Error | Cause | Recovery |
| --- | --- | --- |
| `Error::Malformed` | A body is not of its form, or is longer than `BODY_BYTES_MAX` (32,768 bytes). A body with a token and a credential, or with a credential and no proof, is not of its form | Refuse |
| `Error::Reason` | The reason of the first grant of an enrollment request is empty, longer than 512 bytes, or fails the text check | Correct the reason |
| `Error::Wider` | The first grant of an approval names an audience or a permission that the request does not name, or a later deadline. Or the grant of a child names more than the grant of its parent or its allowance permits, or the parent has no allowance ([Let an agent enroll child agents](grants.md#let-an-agent-enroll-child-agents)) | Approve the request, or a narrower grant. A parent asks for less |
| `Error::Children` | The parent holds the most live children of its allowance | End a child, then enroll again (`Restart`) |
| `Error::Grant(error)` | The first grant refuses: a deadline that passed, a draft that is not valid, a new budget at or before the replay floor, or a policy change | Follow its recovery |
| `Error::Name` | The name is empty, longer than 64 bytes, or fails the [text check](parser-limits.md#text-shown-to-a-person) | Give the name in NFC, with no control or format character |
| `Error::Loopback` | The text is not a loopback address | Give a loopback address |
| `Error::Request` | No open request has the codes: it ended, a finish consumed it, a human declined it, a restore ended it, or a recovery of the account of the approval ended the approval | Make a new request |
| `Error::Expired` | The end of the request or of the offer passed | Make a new request, or a new offer |
| `Error::ShownCode` | A request with no loopback address and no workload, and the application did not turn on the agent-shown code | Pair the agent, or give a loopback address |
| `Error::Offer` | No open offer has the pairing code: the code is wrong, an agent used it, a restore ended it, or a recovery of the account of the owner ended it | The owner makes a new offer |
| `Error::PairingKey` | The `Agents` value has no pairing key | Call `agents.with_pairing(key)` |
| `Error::Dit` | This build on this CPU cannot encode or decode a pairing code with data-independent timing | Refuse |
| `Error::Locked` | The request had `ATTEMPTS_MAX` (5) wrong checks of its user code | Make a new request |
| `Error::Approved` | An account approved the request already | Show the approval |
| `Error::Redirect` | A loopback request has no redirect code or another one, or a request with no loopback address has one | Refuse |
| `Error::NotEnrolled` | The store holds no identity of the agent: no enrollment bound it, its owner revoked it, or a restore lost it. Also a revocation by another human | Enroll again |
| `Error::Rotated` | The new key of a rotation is the current key: a rotation to it committed | Take the rotation as done |
| `Error::Signature` | A signature of a rotation does not verify with its key over the statement of the current generation | Sign the statement of the current generation with both keys |
| `Error::Record` | A record has no valid form | Restore the store from a snapshot |
| `Error::Time` | The time reading has no bound, or a time overflows | Use a reading with a bound |
| `Error::Transition` | The proposal refuses | Follow its recovery |
| `Error::Trust` | The key set of the platform is missing or stale, or the time reading refuses | Refresh the key set |
| `Error::Token` | The token refuses: `jose::Error::Issuer` for another issuer or trust domain, `Audience` for another agent key, `Expired` past its end, or another `jose::Error` | The agent gets a new token |
| `Error::Credential` | The workload credential or its proof refuses | Refuse |
| `Error::Admission` | The trust snapshot does not admit the credential: it has no registration of the workload, or a rotation, a recovery, or a revocation ended the credential | The workload gets a new credential |
| `Error::Workload` | A text of the workload is empty, longer than `WORKLOAD_BYTES_MAX` (2,048 bytes), or fails the [text check](parser-limits.md#text-shown-to-a-person), because a page shows it. Or an approval has a `*` that [Name the workload](#name-the-workload) does not permit, or more than `CLAIMS_MAX` claims. Or the token of a run is of a platform with `Binding::Bearer` | Correct the approval, or enroll each key |
| `Error::Keyless` | The agent holds no key of its own: an approved workload, or a client of the [bearer bridge](bearer-bridge.md). It has no rotation, no child, and no allowance | Refuse |

## Limits

- The first 4 letters of a user code find the request, and the last 4 check it. Only a signed-in human makes a check.
  Each check is a commit at the version of the request, whose audit names the account, and a wrong check counts. Of
  the checks that read one version, only one commits, and only its answer releases. Thus checks at the same time get
  no more answers than one at a time. After `ATTEMPTS_MAX` (5) wrong checks, the request is locked, and one request
  admits a guess with a chance of at most 5 in 160,000.
- A check of an approved request writes its next version too. A finish that read the earlier version conflicts: the
  agent sends the finish again.
- A signed-in human can lock the request of another agent with wrong checks. That agent makes a new request.
- Two open requests whose user codes have the same first 4 letters conflict at the commit of the second. The agent
  asks again.
- A request authenticates no caller, and its audit names the agent. Limit the rate of requests and finishes of one
  client with the admission of the host ([Admit rsauthnz work](admission.md)). A finish that waits is one keyed read
  and writes nothing.
- A user code proves nothing. Anyone can send a human the code of a request of their own agent. So the page shows the
  name and the fingerprint, and asks the human to approve only an agent on their own screen. The loopback flow binds no
  key of a remote agent, and the agent-shown code is off until the application turns it on.
- The redirect code is in the address of the loopback redirect, as an OAuth authorization code is in RFC 8252. It is
  one-use, it goes only to the loopback interface, and it admits nothing without the device code.
- A workload token is a bearer secret until it ends. Do not log the enrollment body. With `Binding::Bearer`, a stolen
  token labels each key, so the approval page can show a true workload with the key of another party. The human still
  compares the fingerprint.
- The host fetches each key set from the address that it configures for the issuer, never from an address in a token.
  An unauthenticated request can start a fetch of `Auth` when the key set is due, but never more than one at a time,
  and after a failure never more than one in each retry time.
- A pairing code has 128 random bits, so a guess of a code has no useful chance. Each guess is one keyed hash and one
  keyed read, and writes nothing. Limit the rate of pairings of one client with the admission of the host.
- A pairing code is a bearer secret until its offer ends or an agent uses it. Do not log the pairing body.

## Support

The enrollment runs in the tests on this Mac (macOS aarch64), on the memory binding, with the test authenticator of the
passkey tests. They cover the journey with the JSON bodies and answers, the substituted owner, a session that ended, two
approvals, the attempt bound, an ended request, the loopback flow, the loopback address rule, a recovery of the owner
between the approval and the finish, and a restore. The web example serves the approval page, the pairing, and the list
of agents, but no browser test runs them.

The pairing runs in the same tests. They cover a code that pairs once, a code past its end, a code with uppercase
letters and a line break, two pairings with one code at one time, a lost reply and the lookup, an offer past its fresh
user verification, a restore, a recovery of the owner, and a scan of each record, `Debug` output, and error for the
code. The agent-shown code runs off and on, and a decline ends a request. The HTTP journey of `rsauthnz-http` pairs an
agent through the routes, and shows that the agent has no access until a grant.

The hosted bootstrap runs in the same tests with an ES256 trust domain that the tests sign for, in the form of a SPIFFE
bundle and of JWT-SVIDs. They cover a token of the configured trust domain, a claim that names an owner, another
trust domain, another key of the agent, an ended token, a bearer platform, and a missing or stale key set. A workload
credential with its proof runs with a trust snapshot, also after a revocation. No token of a SPIRE server or of a
cloud platform ran.

The workload route of `Auth` runs in the HTTP tests of `rsauthnz-http` on the same trust domain: a token enrolls through
`POST /agents/enroll`, the review gives the workload, and the owner approves. A token of another trust domain, of
another key of the trust domain, of another agent key, or past its end answers `403`. A missing or stale key set
answers `503`, one fetch serves each request until a refresh is due, and a failed fetch holds the next one for the
retry time. A workload credential enrolls through `Auth` with a fetched snapshot, and refuses after a revocation from
the next due snapshot.

The rotation and the revocation run in the same tests. They cover a rotation with one key, with another key, and with
a statement of another generation, a repeated rotation, the old key after a rotation, and a rotation back to an
earlier key. They also cover a revocation by another human, each operation after a revocation, a restore before a
revocation and before a rotation, and a new owner with the audit of both owners.

# Enroll an agent

An agent enrolls its own key, and a person approves it with a passkey. The result is an agent identity: the ID of the
agent, its owner, and its public key. The agent never gets the session or a credential of its owner. Its owner comes only
from the approval, never from a value of the agent.

A new agent has no access. When it is enrolled, [grant it access](grants.md).

## Prepare the site

Start with the server of the [quickstart](quickstart.md). An agent needs two more parts: an authorization policy and an
issuer key. Write the policy in `src/policy.rs`. This one lets each account give its agents the action `app:notes.read`:

```rust
use rsauthnz::authz::{Permit, Policy, Request};
use rsauthnz::id::AuthorityVersion;

/// Each account may let its agents read its notes.
pub struct Notes(pub AuthorityVersion);

impl Policy for Notes {
    fn version(&self) -> &AuthorityVersion {
        &self.0
    }

    fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
        (request.action.value() == "notes.read").then(|| request.permit(&self.0))
    }
}
```

In `src/main.rs`, add `mod policy;`, import `rsauthnz::auth`, `rsauthnz::id::AuthorityVersion`, and `std::sync::Arc`, and give
both parts to the builder:

```rust
let custody = Arc::new(FileCustody::open("secrets", Isolation::User)?);
let auth = Auth::builder("http://localhost:8080", "Quickstart")
    .authorization(policy::Notes(AuthorityVersion::new(auth::authority(), &[1])?))
    .issuer(Arc::clone(&custody))
    .build(Memory::new(Schedule::None), &custody, move || clock.read())
    .await?;
```

The route set now serves each route of this page. [Authorize an operation](authorization.md) shows a larger policy.

## Choose a route

A person cannot see from a name or a key whether an agent is their own. An attacker can start a request, show its code, and
ask the person to approve it. So use the first route of this table that the agent can use:

| Route | Use it for | What ties the agent to its owner |
| --- | --- | --- |
| [Loopback](#enroll-an-agent-on-the-computer-of-its-owner) | An agent on the computer of its owner | The browser of the owner brings a one-use code to the address of the agent |
| [Workload](#enroll-a-hosted-agent) | A job in a cluster or in CI | The owner approves the verified workload identity |
| [Pairing](#pair-an-agent) | Each other agent | The owner makes a code and copies it into the agent |
| [Code of the agent](#let-an-agent-show-a-code) | Only an agent that takes no input | The owner checks the name and the key |

A Rust agent uses the [client](client.md), which sends the requests of this page. An agent is no browser: its requests are JSON with `Content-Type: application/json`, and they carry no `Origin`, no
`Sec-Fetch-Site`, and no `Cookie`. Each key, signature, and nonce in a body is base64url with no padding.

Each agent keeps its key in a [custody](custody.md#hold-a-key-of-your-own). It is a key of `Algorithm::MlDsa65EcdsaP256`.
`handle.public_key()` gives the bytes of the member `key`, and `handle.fingerprint()` the text that the owner compares. A
program in another language [computes the fingerprint](custody.md#hold-a-key-of-your-own).

## Pair an agent

1. The owner makes a code with the element [`<rsauthnz-pairing>`](components.md), and selects the first grant there. This needs a
   sign-in in the last 5 minutes. The code serves one agent, for 10 minutes. A page of your own calls `pairingCode`:

   ```js
   import { pairingCode } from "/rsauthnz.js";
   const code = await pairingCode({
     permissions: [{ resource: "app:notes", action: "app:notes.read" }],
     deadline: new Date(Date.now() + 8 * 3_600_000),
   }); // "pair_3f9a08c17d2e55b0c4a91e63f0872b5d"
   ```

   `pairingCode()` gives a code with no grant.
2. The page shows the code once. The owner gives it only to their own agent.
3. The agent makes its key, and sends the key with the code. Send the code only in a body, never in an address.

   ```http
   POST /agents/pair
   Content-Type: application/json

   {"code":"pair_3f9a08c17d2e55b0c4a91e63f0872b5d","key":"<base64url>","name":"build-agent"}
   ```

4. The answer is `{"agent":"rsauthnz:…","owner":"rsauthnz:…","generation":1}`. The agent stores `agent`, its ID. It can
   now [ask for a credential](grants.md#get-an-agent-credential).

After a lost answer, the agent sends the same body to `POST /agents/paired`. It gives the same answer when the pairing
committed, and else a refusal.

## Enroll an agent on the computer of its owner

1. The agent listens on a port of the loopback interface, and sends its key with that address:

   ```http
   POST /agents/enroll
   Content-Type: application/json

   {"name":"desktop-agent","key":"<base64url>","loopback":"http://127.0.0.1:49152/agent"}
   ```

   The address is `http://127.0.0.1:<port>/<path>` or `http://[::1]:<port>/<path>`, with no query. The name `localhost`
   refuses.
2. The answer has `agent`, `user_code`, `device_code`, and `verification_uri_complete`. The agent keeps `device_code` secret,
   shows its key fingerprint, and opens `verification_uri_complete` in the browser. That is your page `/agent`, with the user
   code in its query. Serve the element [`<rsauthnz-agent>`](components.md) there. The owner compares the key with the one that
   the agent shows, and approves the agent. This needs a sign-in in the last 5 minutes.

   A page of your own calls `agentRequest(code)`, and shows `name`, `fingerprint`, and `grant` of the answer as text. Then it
   calls `agentApprove(code, accountId, grant)`, and opens `redirect` of its answer, or it calls `agentDecline(code)`.
3. The browser goes to the address of the agent with `?code=…`. The agent sends that code with its two other codes:

   ```http
   POST /agents/finish
   Content-Type: application/json

   {"user_code":"WDJB-MJHT","device_code":"<base64url>","redirect_code":"<base64url>"}
   ```

   The answer is `{}` after the commit, and `202` before the approval. The request ends after 10 minutes.

The [native agent example](native-agent-example.md) is a complete program with this route.

## Enroll a hosted agent

A job in a cluster or in CI has an identity that its platform signs. The agent sends the token of its platform, and the
approval page shows the verified workload. The workload names no owner: a person still approves it.

### Trust a platform

Give each platform to the builder, with a function that fetches its key set:

```rust
let profile = Profile::new(
    Algorithm::Rs256,
    Kind::Jwt,
    "https://token.actions.githubusercontent.com",
    "https://app.example/agent",
    Limits::default(),
)?;
let platform = Platform {
    keys: KeySet::new(profile, freshness)?,
    binding: Binding::Key,
};
let builder = Auth::builder("https://app.example", "Example").platform(platform, key_set);
```

- The first address is the issuer of the tokens. The second one is the audience that names your site.
- `key_set` gives a future of `Option<Vec<u8>>`: the key set from the address that **you** configure, never from an address in a
  token. With [`Fetch`](https-client.md), it is `move || fetch.get(url)`. Another HTTP client uses TLS, a size limit, and a time
  limit. It logs each failure, because `Auth` sees only `None`.
- For a SPIFFE trust domain, use `Kind::Svid`, and the SPIFFE ID of the trust domain as the issuer.
- With `Binding::Key`, the token names the key of the agent, so a stolen token serves no other key. SPIRE, Google Cloud, and
  GitHub Actions can give such a token. The agent asks for the audience `Binding::Key.audience(audience, &key)`.
- `Binding::Bearer` is for a platform that fixes the audience, such as Kubernetes or a managed identity of Azure. A stolen
  token then serves each key until it ends.

`Auth` fetches the key set only when a request needs it. While no key set serves, the route answers `503`, and the agent
asks again. [Trust snapshots](trust-snapshots.md) explains `freshness`.

### Enroll the agent

The agent adds `"token"` to the body of `POST /agents/enroll`, with no `loopback`. Then it shows the user code, and the owner
opens your page `/agent`. A page of your own shows `workload` of the request first: its `issuer` and its `subject`. The agent
sends `POST /agents/finish` with no `redirect_code` every 5 seconds, until the answer is not `202`.

A workload of the [workload authority](workload.md) of this library sends `"credential"` and `"proof"` in place of a token.
Give its trust to the builder with [`.workloads(…)`](../../src/auth/mod.rs).

### Approve a workload once

A CI job makes a new key in each run. So its owner approves the workload one time, with a grant. Each run then gets a
credential for its own key with no prompt, never wider than the grant.

1. [Trust the platform](#trust-a-platform) with `Binding::Key`. The key set of GitHub Actions is at
   `https://token.actions.githubusercontent.com/.well-known/jwks`.
2. The owner approves the workload on your page, after a sign-in in the last 5 minutes:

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

3. The owner puts `agent` into the workflow. It is no secret. Give the job `id-token: write` and the environment `release`.
4. In each run, the program makes a key and asks GitHub for a token:
   `GET $ACTIONS_ID_TOKEN_REQUEST_URL&audience=<percent-encoded audience>` with
   `Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN`. The member `value` of the answer is the token.
5. The program [asks for a credential](grants.md#get-an-agent-credential) with its key and one more member, `"token"`.
   For the next credential, it asks for a new token.

A token must have the exact subject and the exact text of each claim. An approval has at most 8 claims. A text that ends in
`*` names each text with that start, and the start must have two parts or more. So `octo/app*` refuses, because it also
names `octo/app-other`.

For GitHub Actions, name these three:

- **An environment with a protection rule.** Each person who can push a branch can change the workflow file on it.
- **The workflow file**, with `workflow_ref`. Else each workflow of the repository that gets the environment gets access.
- **The ID of the repository**, with `repository_id`. Another person can take the name of a deleted account.

Such an agent has no key of its own. So it has no key rotation, no child agent, and no request for a grant. Its audit names
the agent, not the run.

| Answer of `POST /agents/credential` | Cause | Correction |
| --- | --- | --- |
| `403`, type `#workload-mismatch` | The subject or a claim is another one | Compare the claims of the token with the approval |
| `403`, type `#grant-ended` | The grant ended | The owner gives a new grant |
| `403`, no type | The token ended or names another key or audience, or the owner revoked the agent | Ask for a new token for the key of the run |
| `503` | The key set does not serve now | Send the request again |

## Let an agent show a code

An agent that takes no input can show its user code. This is the weakest route, so it is off. Turn it on with
`.remote_agents(Remote::ShownCode)`. The agent enrolls with no `loopback`, and polls `POST /agents/finish` every 5 seconds.

The page `/agent` warns the owner, and shows the time of the request. It gives **Deny** the same weight as **Approve**. A page of
your own must do the same. After five wrong codes, the request ends.

## Ask for the first grant

An agent can ask for its first grant in its enrollment, so one approval gives both. It adds three members to the body of
`POST /agents/enroll`. The deadline is in Unix seconds:

```json
{"deadline":1800003600,"reason":"Triage the open issues",
 "permissions":[{"resource":"app:notes","action":"app:notes.read"}]}
```

The page `/agent` then shows the reason, each permission, and the end. The owner can give less access: fewer permissions, an
earlier end, or an approval of each operation. A wider grant refuses. When the agent asks for no access, the element offers the
[access of your page](components.md#set-the-access-and-the-words), so one approval can also give the first grant. On a page of your
own, `grant` of the request has these members.

The agent chooses what it asks for. For an action that a person must always approve,
[demand it in your policy](authorization.md#check-an-agent).

## Replace the key of an agent

The agent signs one statement with its current key and with its new key, so a party with one of them cannot rotate. The
owner, the name, and the grant stay.

```rust
let statement = Rotation::statement(&agent, &current_key, &new_key, generation);
```

`generation` is 1 after the enrollment, and one more after each rotation and each new
[key for other sites](#sign-requests-to-other-sites). The agent sends this body to `POST /agents/rotate`:

```json
{"agent":"rsauthnz:…","old_key":"<base64url>","new_key":"<base64url>",
 "old_signature":"<base64url>","new_signature":"<base64url>"}
```

The old key and each credential of it then refuse. After a lost answer, send the same body again, and use the new key. A
`403` for the second body means that the first one committed.

## Sign requests to other sites

Another site can recognize your agent by its signature
([Web Bot Auth, draft 01](https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01)). The agent signs
with a second key, which gives no access to your site. After its first grant, the agent adds the key one time:

```rust
let web = custody.enroll(KeyId::random(&mut random), Algorithm::Ed25519, &mut random).await?;
client.add_web_key(&agent, &web).await?;
```

Then it signs each request to another site just before it sends it:

```rust
let mut request = Request::get("https://shop.example/cart").body(())?;
client.sign_web(&agent, &web, &mut request).await?;
```

- After a lost answer, add the same key again. A new key replaces the earlier one.
- `Signature-Agent` names an address of your site, `/agents/keys/…`, which serves the public key. When the agent ends, the
  address has no key. A verifier can keep a key for 60 seconds.
- The signature lasts 60 seconds. It covers the method, the host, and the path, but no query and no body.
- Ed25519 is a [classical algorithm](profiles.md), the one that these verifiers have.

`web-bot-auth` 0.3.0 of Cloudflare accepts the signature of a live agent, and refuses it after the agent ends.

## End an agent

`revokeAgent(agent)` ends the agent and its grant. It needs only a signed-in session.
[Stop each agent at once](grants.md#stop-each-agent-at-once) ends all agents of the owner. To give an agent to another
person, revoke it and enroll it again. No operation changes an owner.

## Lost answers and restore

- **An enrollment or a pairing code.** Make a new one. The earlier one ends unused.
- **A finish.** [Ask for a credential](grants.md#get-an-agent-credential). A credential, or a `403` with the type
  `#grant-ended`, means that the finish committed. After a `403` with no type, enroll again.
- **A restore** ends each open request and code. An agent that enrolled, or changed one of
  its keys, after the snapshot enrolls again. A revoked agent and a replaced key never serve again.

## Without `Auth`

The module [`rsauthnz::agent`](../../src/agent/mod.rs) gives each step as a proposal that you commit to your store. Its
documentation has the steps, the limits, and the errors.

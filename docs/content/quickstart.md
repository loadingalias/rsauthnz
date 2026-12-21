# Quickstart: passkeys and sessions

This page gives the shortest path to a site where a person signs up with a passkey, signs in, sees the session, and
signs out. The server is one `Auth` value and the route set of `rsauthnz-http`, mounted on axum. The page is one HTML
file that calls the browser adapter. The code is the package `examples/quickstart` of the repository.

`Auth` keeps the ceremony state for one use, requires user verification at registration, writes each change and its
audit record in one commit, and sets the session cookie only after that commit. Its parts are explained in
[What `Auth` does](#what-auth-does).

## Before you start

- A checkout of the repository, and the nightly toolchain that its `rust-toolchain.toml` pins. rsauthnz has no
  crates.io release yet.
- A browser with a passkey provider, such as Chrome with a platform authenticator. Safari omits the `__Host-` session
  cookie on `http://localhost` ([Run the web example](web-example.md#use-https-on-localhost) gives the HTTPS setup).
- A new, empty directory to run the server in. The server keeps its site secret there.

## Run it

1. In the new directory, make the directory of the site secret. Only your user can read it:

   ```sh
   mkdir -m 700 secrets
   ```

2. From the same directory, start the server. Replace `<checkout>` with the path of the repository:

   ```sh
   cargo run --locked --manifest-path <checkout>/Cargo.toml -p quickstart
   ```

3. Open `http://localhost:8080`. Enter a name, such as `alice`, and select **Sign up**. Make the passkey in the
   provider. The page still shows `Signed out`: a sign-up opens no session.
4. Select **Sign in with a passkey**, and pick the passkey. The page shows `Signed in as alice`.
5. Select **Sign out**. The page shows `Signed out`.

The store is in memory, so a restart of the server loses each account. The site secret stays in `secrets`. Delete the
directory when you finish.

After a restart, a sign-in with an earlier passkey refuses, and the page shows `rsauthnz: refuse (403)`. The provider
keeps the passkey, because the server cannot prove that it never had it. Delete the passkey in the provider, and sign
up again.

For two to three seconds after the server starts, a sign-in waits: the store accepts no sign-in challenge from before
its start. The browser adapter asks again after each `Retry-After`, so the person sees only a short wait.

## The server

`examples/quickstart/src/main.rs`:

```rust
use axum::body::{Body, Bytes};
use axum::http::{Request, request::Parts};
use axum::{Router, response::Html, routing::get};
use core::time::Duration;
use rsasync::clock::PhysicalClock;
use rsauthnz::{auth::Auth, custody::FileCustody, custody::Isolation};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::Routes;

#[tokio::main]
async fn main() -> Result<(), Box<dyn core::error::Error>> {
    let clock = PhysicalClock::new()?.with_bound(Duration::from_secs(1));
    let custody = FileCustody::open("secrets", Isolation::User)?;
    let auth = Auth::builder("http://localhost:8080", "Quickstart")
        .build(Memory::new(Schedule::None), &custody, move || clock.read())
        .await?;
    let routes = Routes::new(auth)?;
    // A route of the application: the name of the account of the session. A clone of `routes` serves the same `Auth`.
    let me = routes.clone();
    let app = Router::new()
        .route("/", get(Html(include_str!("../index.html"))))
        .route(
            "/me",
            get(async move |request: Request<Body>| match me.session(&request).await {
                Ok((_, account)) => Ok(account.name().as_str().to_owned()),
                Err(problem) => Err(problem.response(me.site()).map(Body::from)),
            }),
        )
        .fallback(async move |parts: Parts, body: Bytes| {
            routes.serve(Request::from_parts(parts, body)).await.map(Body::from)
        });
    let listener = tokio::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 8080)).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

- `PhysicalClock` is the system clock of rsasync, with the feature `std`. `Auth` refuses a clock with no uncertainty
  bound. macOS and Windows give no bound, so the server states one second. On Linux, remove `.with_bound(…)`: the
  kernel gives its maximum error, and a clock that is not synchronized refuses at the build.
- `FileCustody` keeps the site secret in a file of the directory, readable only by your user
  ([Hold keys in custody](custody.md)).
- `Memory` is the memory binding of `rsauthnz-conformance`. A real site gives its own binding
  ([Write a storage binding](storage-binding.md)).
- `Routes::serve` takes a request whose body the framework read. The `Bytes` extractor of axum reads it within the body
  limit of axum. The route set refuses a body over 16 KiB.
- `/me` is a route of the application. `Routes::session` gives the session and its account. Else its `Problem` gives
  the response, such as `403` with `{"recovery":"refuse"}` for a request with no session. The response for an ended
  session also clears its cookies. The future of `session` holds no part of the request, so an axum handler can await
  it with `Request<Body>`.

## The page

`examples/quickstart/index.html`:

```html
<!doctype html>
<meta charset="utf-8">
<title>Quickstart</title>
<p id="status"></p>
<form id="sign-up"><input name="name" required> <button>Sign up</button></form>
<button id="sign-in">Sign in with a passkey</button>
<button id="sign-out">Sign out</button>
<script type="module">
  import { signUp, signIn, signOut, session } from "/rsauthnz.js";
  const status = document.getElementById("status");
  const show = async () => {
    const account = await session();
    status.textContent = account ? `Signed in as ${account.name}` : "Signed out";
  };
  const run = (action) => action().then(show, (error) => { status.textContent = error.message; });
  document.getElementById("sign-up").onsubmit = (event) => {
    event.preventDefault();
    run(() => signUp(new FormData(event.target).get("name")));
  };
  document.getElementById("sign-in").onclick = () => run(signIn);
  document.getElementById("sign-out").onclick = () => run(signOut);
  show();
</script>
```

The route set serves the browser adapter at `/rsauthnz.js`. Each call of the adapter throws a `Problem` with the
recovery of a refusal ([Use the browser adapter](browser-adapter.md)).

## Use it in your own project

rsauthnz has no crates.io release yet, so a project takes it from a checkout of the repository.

1. Copy `rust-toolchain.toml` and `Cargo.lock` of the checkout into the project. The toolchain file selects the
   nightly that rsauthnz needs. The lock holds the tested commits of rsasync and the other Git dependencies: without
   it, Cargo takes their current `main`.
2. Give the project the dependencies of the quickstart. Replace `<checkout>` with the path of the repository:

   ```toml
   [dependencies]
   axum = { version = "=0.8.9", default-features = false, features = ["http1", "tokio"] }
   rsasync = { git = "https://github.com/loadingalias/rsasync", branch = "main", default-features = false, features = ["std"] }
   rsauthnz = { path = "<checkout>", features = ["native-custody"] }
   rsauthnz-conformance = { path = "<checkout>/rsauthnz-conformance" }
   rsauthnz-http = { path = "<checkout>/rsauthnz-http" }
   tokio = { version = "=1.54.1", default-features = false, features = ["macros", "net", "rt-multi-thread"] }
   ```

3. Copy `src/main.rs` and `index.html` of `examples/quickstart`, and run `cargo run` in the project.

## Manage the sessions

The same route set serves the sessions of the account. In the page:

```js
import { session, sessions, revoke, renew, signOut } from "/rsauthnz.js";
const account = await session();                       // The account of this session, or null.
const list = await sessions();                         // [{ key, current, started }]
await revoke(list.find((item) => !item.current).key);  // End another session: needs a sign-in in the last 5 minutes.
for (const item of await sessions()) if (!item.current) await revoke(item.key); // End each other session.
await renew();                                         // A new identifier for this session.
await signOut();                                       // End this session.
```

A sign-in always ends the session of the browser and gives a new identifier. The end of another session needs a fresh
user verification: a sign-in with user verification at most 5 minutes old. After that, `revoke` throws a `Problem` with
the recovery `verify`, and the person signs in again.

In a route of your server, `routes.session(&request).await` gives the session and its account, as `/me` of
[The server](#the-server) shows ([The route set](http-binding.md#the-route-set)).

## Manage the account

The route set also serves the passkeys, the names, and the recovery of the account. In the page:

```js
import { account, addPasskey, renamePasskey, removePasskey, renameAccount, recoveryCode, recover } from "/rsauthnz.js";
const page = await account();                  // Names, passkeys [{ id, name }], and sessions, or null.
await addPasskey();                            // Another passkey: needs a sign-in in the last 5 minutes.
await renamePasskey(page.passkeys[0].id, "Laptop");
await removePasskey(page.passkeys[1].id);      // Needs a recent sign-in. The provider forgets the passkey.
await renameAccount("ally", "Ally");           // A new name needs a recent sign-in. The provider shows the names.
const code = await recoveryCode();             // Show it once: it ends the earlier code. Needs a recent sign-in.
await recover("ally", code);                   // On a new device: a new passkey and a session. Each other one ends.
```

A recovery spends its code, so give the person a new code at once. An invitation also needs a policy of your server
that permits it: `Auth::builder(…).authorization(policy)`. Then `invite(name)` gives a value for the recipient, and
`activate(value)` on the device of the recipient makes the account and its passkey
([Issue an invitation](accounts.md#issue-an-invitation)).

A CLI of the account needs the issuer key of your server: `Auth::builder(…).issuer(custody)`. Then the person approves
the CLI with `cliRequest(code)` and `cliApprove(code, accountId)`
([Enroll the CLI from a browser](cli.md#enroll-the-cli-from-a-browser)).

## Sign in with a provider

Use an HTTPS site. Register one callback for each issuer, for example `https://app.example/provider/callback/work`.
Choose a [web profile](provider-sign-in.md#choose-a-web-profile) for the registration.
The following OpenID Connect example uses the [client and DPoP keys and freshness bounds](provider-sign-in.md#configure-the-issuers) of the registration.
Supply their custody as `keys` and a bounded HTTPS function, `send`, for the [provider requests](provider-sign-in.md#the-short-path).
Reuse the site custody. Set `store` to the storage binding and `clock` to the function that reads the clock.

```rust
use rsauthnz::{crypto::Algorithm, oidc::{Config, Security}};
let work = Config::discovery(
    "https://accounts.example", "app", "https://app.example/provider/callback/work",
    Security::fapi2(&client_key, &dpop_key), &[Algorithm::Es256], freshness,
);
let auth = Auth::builder("https://app.example", "Example")
    .identity_providers(&[work], keys, |request| Box::pin(send(request)))?
    .build(store, &custody, clock).await?;
let routes = Routes::new(auth)?;
```

For automatic registration, [configure federation trust](provider-sign-in.md#use-federation-trust) with pinned anchors.
For a CLI, use the [system browser](provider-sign-in.md#sign-in-from-a-native-application) or a [device code](provider-sign-in.md#sign-in-without-a-browser-on-the-device).
If your provider requires a client certificate, [configure mutual TLS](provider-sign-in.md#use-mutual-tls) before the first request.
This protected profile uses redirects. A compatible issuer can also offer [FedCM sign-in](provider-sign-in.md#sign-in-with-fedcm).
For [provider sign-out](provider-sign-in.md#sign-out-with-a-provider), register the return address and offer a separate button.
To call a provider API, [request consent for specific scopes](provider-sign-in.md#request-provider-api-access) through the code flow.

Use one action per button. The first three actions send the browser to the provider.
The route set handles the callback and returns the browser to `/`.

```js
import { providerSignUp, providerSignIn, linkProvider, providerLinks, unlinkProvider } from "/rsauthnz.js";
const work = "https://accounts.example";
signup.onclick = () => providerSignUp(work, "alice");
signin.onclick = () => providerSignIn(work);
link.onclick = () => linkProvider(work);
list.onclick = async () => showLinks(await providerLinks());
remove.onclick = () => unlinkProvider(selectedLink);
```

Show each link by issuer and subject. Give `unlinkProvider` the entry that the person selects.
Link and unlink need a sign-in with user verification in the last five minutes.
An account must keep a passkey or another provider link.

## Give an agent access

An agent, such as a coding assistant, calls your server in the name of its owner: only for the actions that the owner
grants, only until the deadline of the grant, and never past the authority of the owner. The agent keeps its own key,
and it never holds the session of its owner. Add an authorization policy and an issuer key to the server:

```rust
use rsauthnz::authz::{Permit, Policy, Request, Requirements};
use rsauthnz::id::AuthorityVersion;

/// Each account may let its agents read its notes.
struct Notes(AuthorityVersion);

impl Policy for Notes {
    fn version(&self) -> &AuthorityVersion {
        &self.0
    }

    fn resolve(&self, request: &Request<'_>) -> Option<Permit> {
        (request.action.value() == "notes.read").then(|| Permit {
            principal: request.principal.clone(),
            action: request.action.clone(),
            resource: request.resource.clone(),
            version: self.0.clone(),
            requires: Requirements { user_verified: true, phishing_resistant: true, max_age: Duration::from_secs(86_400) },
            expires: Duration::MAX,
        })
    }
}
```

```rust
let custody = Arc::new(FileCustody::open("secrets", Isolation::User)?);
let auth = Auth::builder("https://notes.example", "Notes")
    .authorization(Notes(AuthorityVersion::new(auth::authority(), &[1])?))
    .issuer(Arc::clone(&custody))
    .build(Memory::new(Schedule::None), &*custody, move || clock.read())
    .await?;
```

The build makes the issuer key in the custody at its first start, and writes the record of the policy version. In
each route of your API, one call checks the request of an agent and gives its granted scope:

```rust
let granted = routes.agent(&request, &Id::new("app", "notes.read")?, &Id::new("app", "notes")?).await?;
```

An agent on a TLS connection of your own protocol proves its key once for the connection:
`auth.native_session(challenge, &connection, &credential, &proof)`. Then check each action with
`auth.native_agent(&session, &action, &resource)` ([Authenticate an agent on a TLS
connection](native-sessions.md#establish-the-session-through-auth)).

An agent on the computer of its owner enrolls on the loopback route: it sends its key to `/agents/enroll` and opens
your page `/agent` with its user code in the address. There the owner approves it. Each other agent pairs: the owner
makes a pairing code on your page, and copies it into the agent, which sends its key and the code to `/agents/pair`.
A hosted agent, such as a job in a cluster, sends a token of its workload to `/agents/enroll`, and your page shows the
verified workload first: give the platform of its tokens with `.platform(platform, fetch)`
([Serve the workload route through `Auth`](agent-enrollment.md#serve-the-workload-route-through-auth)).
A new agent has no access. The owner grants it access, sees its last use, and ends the grant on your page of active
access:

```js
import { agentRequest, agentApprove, pairingCode, grant, agents, revokeGrant } from "/rsauthnz.js";
const code = new URLSearchParams(location.search).get("code");
const { agent, name, fingerprint, accountId } = await agentRequest(code); // Show the name and the fingerprint.
location.assign((await agentApprove(code, accountId)).redirect);         // Back to the agent. Needs a recent sign-in.
// On the page of active access:
const pairing = await pairingCode();                                      // Show once: "pair_…". Needs a recent sign-in.
const list = await agents();                                              // [{ agent, name, route, created, grant }]
await grant(agent, [{ resource: "app:notes", action: "app:notes.read" }], new Date(Date.now() + 86_400_000));
await revokeGrant(agent);                                                 // The next request of the agent refuses.
```

An agent with `grant: null` has no access: mark it, so the owner sees an agent that they did not add
([Enroll an agent](agent-enrollment.md#choose-a-route)).

The agent then gets a credential at `/agents/credential` and signs each request with it
([Sign the requests of an agent](http-signatures.md)). An OAuth client, such as an MCP client, uses the bearer bridge
of the same `Auth` with `.bridge(clients, resources, scopes)`. For clients that you do not configure,
[add an HTTPS fetch](bearer-bridge.md#use-the-https-fetch) with `.documents(fetch)`. Your consent page at `/oauth/authorize` calls
`authorization()`, `approveClient(permissions, deadline)`, or `denyClient()`
([Serve the bearer bridge](bearer-bridge.md)). A permission with `approval: true` needs the approval of its owner for
each operation: the agent asks at `/approvals`, and your page at `/approve` holds the element `<rsauthnz-approval>`
([Serve approvals through `Auth`](operation-approval.md#serve-approvals-through-auth)).
A permission with a `budget` lets the agent act with no prompt within a limit in each window, and its `threshold` asks
the owner for each operation over it ([Set a budget](grants.md#set-a-budget)).

## What `Auth` does

| Concern | Behavior |
| --- | --- |
| Ceremonies | A registration challenge is a pending record for 300 seconds, used once, and the registration requires user verification. A sign-in challenge holds its time under an HMAC tag, writes nothing, and serves one sign-in |
| Commits | Each ceremony commits its changes and its audit record in one atomic commit. The session cookie comes only after the commit of the sign-in |
| Lost replies | A commit whose reply is lost is recovered by the driver. The server never signs in a second time by itself. A request that stops during its commit, as when the client disconnects, gets no cookie, and the store never gets its commit again |
| Site secret | 32 bytes in custody. HKDF-SHA256 derives the challenge key, the key of the pairing codes, the key of the refresh tokens of the bridge, and the keys of the session assertions. The store keeps a check value, so a server with another secret refuses to start. No session and no recovery code needs the secret |
| Issuer key | An ML-DSA-65 + ECDSA P-256 key in the custody of the issuer (`.issuer(custody)`). It signs the credentials of CLIs and agents and the tokens of the bridge. The store keeps its fingerprint, so a server with another issuer key refuses to start |
| Sessions | The AAL2 times of NIST SP 800-63B-4: 24 hours from the sign-in, 1 hour with no request. The store keeps only an HMAC tag of the identifier. The browser holds two cookies: `__Host-session`, the identifier, and `__Host-assertion`, a signed assertion of the session, for 60 seconds by default ([Check an application request without a store read](sessions.md#check-an-application-request-without-a-store-read)) |
| Concurrency | Reads take no lock. Each commit takes one driver of a pool (`Builder::drivers`, default 1). At most 64 requests wait for a driver, and 8 for one passkey; the next one gets `503` |
| Entropy | One root generator from the operating system. A copy of the process that a fork made refuses each draw |
| Expiry | At most once each second, a request that takes a driver first removes ended records |
| Algorithm retirement | `auth.retire(&access, retirement)` retires a broken signature primitive. Each passkey, session, CLI, and agent request that depends only on it refuses at its next check ([Retire a broken algorithm](algorithm-retirement.md)) |

## Before production

1. Use an HTTPS origin, such as `https://app.example`. With a relying party ID other than the host, call
   `.rp_id("example.com")` on the builder.
2. Give your storage binding in place of `Memory` ([Write a storage binding](storage-binding.md)). Its conformance
   suite must pass.
3. Keep the site secret in a custody of the host: the file custody on a protected volume, or the Keychain custody on
   macOS. Each server of the site uses the same secret. Two sites can use one custody: each site keeps its keys at
   IDs of its own relying-party ID ([The keys of a site](custody.md#the-keys-of-a-site)).
4. Size the pool and the admission: `.drivers(n)` for a store that takes several writers, and `.admission(…)` for the
   queue, the share of one passkey, and a commit budget ([Admit rsauthnz work](admission.md)).
5. Close open sign-up with `.sign_up(SignUp::InvitationOnly)` if only invitations make accounts.

## When the build refuses

| Error | Cause | Correction |
| --- | --- | --- |
| `Error::Clock` | The clock gives no uncertainty bound | Give a bound, or synchronize the clock on Linux |
| `Error::Secret` | The store holds the check value of another site secret | Use the custody of the site. A new secret ends each open challenge |
| `Error::Issuer` | The custody of the issuer does not hold the key that the issuer record names | Use the custody of the issuer: each server of a site shares it. A rotation ([Rotate the issuer key](custody.md#rotate-the-issuer-key)) and the import of a move whose issuer key stayed behind ([Move an authority](export.md)) change the key |
| `Error::Custody` | The custody refused the secret or the issuer key, for example a directory that another account can read | Correct the custody ([Errors](custody.md#errors)) |
| `Error::Passkey` | The origin is not `https://` and a domain name, or `http://localhost` | Correct the origin |
| `Error::Fork` | The process is a copy that a fork made | Build the `Auth` in the child |
| `Error::NoIssuer` | A bearer bridge with no issuer | Give the custody of the issuer: `.issuer(custody)` |
| `Error::Bridge` | A client, a resource, or a scope of the bridge is not of its form, or the origin is not `https://` | Correct the configuration of the bridge ([Configure the bridge](bearer-bridge.md#configure-the-bridge)) |

## Next steps

- [Mount the HTTP binding](http-binding.md): the route set and each check of a request.
- [Register and sign in with passkeys](passkeys.md): the explicit path of each ceremony, on the same mechanisms.
- [Run the web example](web-example.md): the full account journey on `Auth`, with invitations, recovery, and the CLI.
- [Run several servers on one store](servers.md).
- [Move a site to another store](export.md#move-an-auth-site), with its passkeys, sessions, and recovery codes.

# Connect an MCP client

MCP clients, such as Claude, ChatGPT, or Cursor, use OAuth. The bearer bridge makes your `Auth` their authorization server. The
client sends a person to your consent page, the person gives a [grant](grants.md), and the client gets a token for 15 minutes.
The client and its grant then show in the [active access](grants.md#show-the-active-access) of the person, as each agent does.

A bearer token serves each person who holds it. An agent that can hold a key [enrolls](agent-enrollment.md) instead, and signs
each request.

## Add the bridge

```rust
use rsauthnz::bridge::{Format, Resource, Scope};
use rsauthnz_rsnetwork::documents::Fetch;

let mcp = Resource {
    uri: "https://app.example/mcp".into(),
    audience: rsauthnz::auth::audience(),
    format: Format::Native,
};
let read = Scope { name: "notes.read".into(), action: Id::new("app", "notes.read")? };
let fetch = Fetch::new()?;
let builder = Auth::builder("https://app.example", "Example")
    .authorization(policy)
    .issuer(custody)
    .bridge(vec![], vec![mcp], vec![read])
    .documents(move |url| fetch.tokio(url));
```

- The [policy](authorization.md) says which access a person can give, and the [custody](custody.md) of the issuer signs the tokens.
- A `Scope` maps a scope value of OAuth to an action of your application.
- `documents` serves each client that names itself by the URL of its metadata document. MCP clients do this.
- The empty list holds the [clients that have no document](#add-a-client-with-no-document).

The [route set](http-binding.md) now serves the metadata, the token endpoint, and the data of the consent page.

## Show the consent page

Serve a page of your own at `/oauth/authorize`. When `session()` gives `null`, let the person sign in first. Then:

```js
import { approveClient, authorization, denyClient } from "/rsauthnz.js";
const { client, resource, requested } = await authorization();
show(client.name, client.described, resource, requested);
approve.onclick = () => approveClient({
  permissions: requested.map(({ resource, action }) => ({ resource: resource ?? "app:notes", action })),
  deadline: new Date(Date.now() + 30 * 86_400_000),
});
deny.onclick = () => denyClient();
```

- Each client can claim any name. So always show `client.described`, the host of its document, beside the name.
- An action from a scope names no resource. Your page or the person selects it.
- The person can give less than the client asks for. The approval needs a sign-in in the last 5 minutes.

## Check the token in your endpoint

```rust
let (action, resource) = (Id::new("app", "notes.read")?, Id::new("app", "notes")?);
let granted = routes.agent(&request, &[(&action, &resource)]).await?;
```

This is [the check of each agent](grants.md#check-each-request). It reads the current grant, so a revoked client refuses at its
next request. A request with no token gets `401` with the address of the metadata, which starts the sign-in of the client. After
the end of a token or a change of its grant, `401` makes the client refresh it.

When the resource is at another host, such as `https://mcp.example/mcp`, send each `GET` of
`/.well-known/oauth-protected-resource/mcp` at that host to the route set. The endpoint there checks the token with a
[`Backend`](backend.md#check-the-request-of-an-agent).

## Select the format of the tokens

| `Format` | Use it for | A revocation refuses |
| --- | --- | --- |
| `Native` | Your own routes and backends | The next request |
| `Reference { introspection }` | A server with an OAuth library. It asks your site about each token | The next request |
| `Jwt(algorithm)` | A server with a JWT library. It checks each token itself | After the end of the token, at most 15 minutes |

A native token is longer than 4 KB. A reference token has 43 characters.

For `Jwt`, select the strongest algorithm that the library of the server checks: `MlDsa65EcdsaP256`, `MlDsa65`, `Ed25519`, or
`Es256`. The first two resist a quantum computer. For a library with only `RS256`, use `Reference`. The library needs two values:

- The issuer is the origin of your site, and the audience is the `uri` of the resource.
- The key set is at `/.well-known/jwks.json`. The metadata of the site also names it.

The [custody](custody.md#select-a-custody) of the issuer makes one key for each algorithm. A TPM and a Secure Enclave make only
`MlDsa65EcdsaP256` keys, so with another algorithm the site does not start.

A `Jwt` or a `Reference` never holds an action with a [budget](budgets.md) or an approval of each operation. Its server cannot
charge or consume them.

For `Reference`, make the secret of the server one time. Give `secret` to the server, and put `digest` in the format:

```rust
let (secret, digest) = rsauthnz::bridge::introspection_secret(&mut random)?;
let format = Format::Reference { introspection: digest };
```

The server sends each token to your site, with the URL-encoded URI of its resource as the user name:

```sh
curl https://app.example/oauth/introspect -u "https%3A%2F%2Fdocs.example%2Fapi:$SECRET" --data-urlencode "token=$TOKEN"
```

The answer is `{"active":true,…}` with the owner, the client, and the actions, or `{"active":false}`.

## Use the HTTPS fetch

A client selects the URL of its document, so the fetch must not reach your own network. The
[`Fetch`](../../rsauthnz-rsnetwork/src/documents.rs) of `rsauthnz-rsnetwork` connects only to public addresses, follows no
redirect, and stops after 5 seconds or 5 KiB. Make one `Fetch` for the site.

- On Tokio, use the feature `tokio` and `fetch.tokio(url)`. On rsasync, use the feature `rsasync` and `fetch.rsasync(&service, url)`.
- For a client on your own computer, set `fetch.egress = Egress::Loopback`.
- `Fetch::new()` reads the certificate roots of the system one time. Make a new one after a change of the roots.
- If a fetch fails, the bridge uses the last document for at most 24 hours. With no document, the client refuses.

For another HTTP client, follow the rules of [`Builder::documents`](../../src/auth/mod.rs).

## Add a client with no document

```rust
use rsauthnz::bridge::Client;

let editor = Client {
    id: "editor".into(),
    name: "Example Editor".into(),
    redirects: vec!["http://127.0.0.1/callback".into()],
    jwks: None,
};
```

A redirect address matches exactly. Only a loopback address, such as `127.0.0.1`, accepts each port. With `jwks`, the client must
sign its token requests (`private_key_jwt`).

## Accept an enterprise identity assertion

With an ID-JAG, a client of an enterprise gets a token with no browser: the identity provider of the enterprise signs the
assertion.

1. Add the provider to [`identity_providers`](provider-sign-in.md). Each person signs in with it one time, which links the account.
2. Name the provider with `Builder::enterprise(Enterprise { issuer, preapproval: None })`.
3. The client must authenticate with its keys, from its document or from `jwks`.

The assertion only names the person. The person must also approve the client one time on the consent page. To skip this step, give
the permissions in `preapproval`. Your policy must then permit the action `rsauthnz:bridge.preapprove` for the person
on the resource `rsauthnz.client:<client_id>`. The client gets no refresh token: it asks for a new assertion.

## When a token request fails

The token endpoint answers with the error codes of OAuth. [`bridge::Error`](../../src/bridge/mod.rs) gives the cause of each one.

- **A code or a refresh token serves one time.** A second use shows that two parties hold it, so it ends the grant. A client that
  lost the answer must not send the request again. It starts a new authorization.
- **A restore of the store** ends each code and each refresh token. The person approves again.
- **A client with DPoP** gets a token that only its key can use. The route set and `routes.agent` check the proof.

## Without `Auth`

[`rsauthnz::bridge`](../../src/bridge/mod.rs) gives each step as a proposal, and
[`rsauthnz_http::bridge`](../../rsauthnz-http/src/bridge.rs) reads the requests and writes the responses.

## Tested clients

The MCP TypeScript SDK (`@modelcontextprotocol/client` 2.4.0) got a token for its metadata document and called a tool on
2026-12-10. The ID-JAG path ran only with a test provider.

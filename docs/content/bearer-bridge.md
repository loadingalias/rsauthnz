# Issue access tokens to an MCP client

The bearer bridge lets an OAuth client, such as an MCP client, call a resource of the application with an access
token. The token comes from a grant that a human approves: named resource actions, one resource, and a deadline.
Module `rsauthnz::bridge` is a narrow OAuth 2.1 authorization server, and `rsauthnz_http::bridge` maps its endpoints
to `http` values. The bridge issues no ID token and runs no federation.

Use the bridge only for a client that cannot enroll a key, such as Claude, ChatGPT, or Cursor through MCP. An agent
that can enroll a key signs each request, so it holds no bearer secret ([Sign the requests of an
agent](http-signatures.md)).

For a site, start with [Give an agent access](quickstart.md#give-an-agent-access): one `Auth` and its route set run
the bridge with `.bridge(clients, resources, scopes)`: the metadata, the authorization data of the consent page, the
approval, and the token endpoint, and `routes.agent` checks a bearer token for the site. Add `.documents(fetch)` to
serve clients that you do not configure ([Accept clients of metadata documents](#accept-clients-of-metadata-documents)).
This page gives the explicit path, on the same mechanisms.

## How the bridge works

Each owner has one **client agent** for each client: an agent identity with no key, named by the client identifier
(`agent::Holder::Client`), with an identifier derived from the owner and the client. The first approval writes it and
its grant. Each later approval of the same client writes a new revision of that grant. So the active-access page
lists one entry for each client, and a revocation ends the client on each device.

1. The client sends the human to the authorization endpoint. The bridge checks the request.
2. The consent page shows the client, the resource, and the actions that the client asks for. The human chooses the
   permissions and the deadline, and approves with a fresh user verification. One commit writes the client agent, its
   grant, and a one-use authorization code.
3. The browser goes back to the client with the code, the `state`, and the issuer (`iss`,
   [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)).
4. The client exchanges the code and its code verifier at the token endpoint. The commit marks the code as used and
   issues the access token and the first refresh token.
5. The client sends the token in `Authorization: Bearer <token>`. The resource checks each request against the grant
   and the current authority of the human.
6. Before the token ends, the client sends its refresh token to the token endpoint. The commit replaces the refresh
   token, and issues a new access token and a new refresh token ([Refresh a token](#refresh-a-token)).

| Item | Value |
| --- | --- |
| Code lifetime | 60 seconds (`bridge::CODE_LIFETIME`) |
| Token lifetime | 15 minutes (`grant::LIFETIME_DEFAULT`), and never past the grant deadline |
| Code challenge | `S256` only ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)) |
| Resources of one request | One `resource` ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)); a token has one audience |
| Client authentication | None: PKCE binds the code to the client. A configured client with `jwks`, or a client of a metadata document, can use `private_key_jwt` |
| Grant types | `authorization_code` and `refresh_token`. With `Builder::enterprise`, also the JWT bearer grant of an ID-JAG ([Accept an ID-JAG](#accept-an-id-jag-from-an-enterprise-identity-provider)) |
| Clients | Configured clients, and with `Documents::On`, each client whose `client_id` is the URL of its metadata document |
| Refresh tokens | One for each token response of a code or a refresh token. Each refresh replaces it, and it ends at the grant deadline. An ID-JAG gives none |

## Formats and the revocation window

The configuration of each resource selects the format of its tokens (`bridge::Format`):

| Format | For | A revocation takes effect |
| --- | --- | --- |
| `Native` | A resource server that verifies with rsauthnz and reads the store | At the next request: the check reads the current grant |
| `Jwt` | A resource server outside the family, with a JWT library | When the token ends: its verifier has no store. This is the residual revocation window, at most 15 minutes. A resource server that gets the [security events](events.md) of the site ends the token earlier |
| `Reference { introspection }` | A resource server that cannot read the store and needs a small token, with an OAuth library that supports introspection | At the next introspection: the answer reads the current grant |

A reference token is the base64url text of a random handle of 32 bytes: 43 characters. The bridge records the claims of
the token at the digest of the handle until its end, also when a DPoP key binds it. The resource server asks the
introspection endpoint about each token ([Introspect a reference token](#introspect-a-reference-token)). Choose it when
token size matters more than one lookup for each request: a native token with the default composite key is longer than
4 KB.

A native token is the base64url text of a COSE credential. It carries one signature of the issuer key: with the default
composite ML-DSA-65 + ECDSA P-256 key, that signature alone has more than 3,300 bytes, so the text is longer than 4 KB. It names the client agent, its owner, and the revision of its grant, with the purpose
`rsauthnz:bridge` and no `cnf` key.

A JWT access token follows [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068): `typ` is `at+jwt`, and the issuer key
signs it under its own algorithm. Its claims:

| Claim | Value |
| --- | --- |
| `iss` | The issuer URI of the bridge |
| `sub` | The human owner, in the text form `namespace:value` |
| `aud` | The resource URI |
| `act.sub` | The client agent ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) |
| `client_id` | The client |
| `jti` | The serial of the token |
| `iat`, `exp` | The issue and the end, in whole seconds |
| `scope` | The configured scope values of the granted actions, when one names a granted action |
| `authorization_details` | The granted resource actions ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)) |

A JWT access token and the introspection of a reference token name no action with a [budget](grants.md#set-a-budget) or
an [approval of each operation](operation-approval.md). Their resource server commits nothing through the store of the
authority, so it must never admit such an action ([Paths that serve no limit](grants.md#paths-that-serve-no-limit)). A
native token names it: the application checks the token, and charges the budget and consumes the approval in the commit
of each operation.

The authorization details have the type `resource_actions` (`bridge::DETAILS_TYPE`), one object for each resource:

```json
[{"type":"resource_actions","identifier":"acme:repo-x","actions":["acme:repo.read"]}]
```

## Configure the bridge

Build one `Bridge` from the grants of the authority, the issuer URI, and the clients, resources, and scopes. Each value
comes from the configuration of the host, never from a request.

```rust
use rsauthnz::bridge::{Bridge, Client, Documents, Format, Resource, Scope};
use rsauthnz::grant::Grants;
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;

let grants = Grants::new(Id::new("acme", "agents")?, Limits::default());
let client = Client {
    id: "https://claude.example/oauth/client.json".into(),
    name: "Claude".into(),
    redirects: vec!["http://127.0.0.1:33418/callback".into()],
    jwks: None,
};
let mcp = Resource {
    uri: "https://mcp.acme.example/mcp".into(),
    audience: Id::new("acme", "mcp")?,
    format: Format::Native,
};
let read = Scope { name: "repo.read".into(), action: Id::new("acme", "repo.read")? };
let bridge = Bridge::new(grants, "https://acme.example", refresh_key, vec![client], vec![mcp], vec![read], Documents::Off)?;
```

`refresh_key` is the secret key of the refresh tokens: 32 random bytes that custody keeps, the same on each server of
the authority. A new key ends each refresh token of the earlier key. `Auth` derives it from its site secret.

`Bridge::new` refuses with `Error::Issuer` for an issuer that is not `https://` with no query and no fragment. It
refuses with `Error::Config` for no resource, no client with `Documents::Off`, more than 32 of a kind
(`CONFIGURED_MAX`), or a value that is not of its form or is there twice. A redirect URI is `https://`, or `http://` on
a loopback address for a native application ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252), section 7.3). A
resource URI is `https://`.

A configured client can hold `jwks`: the JWK set of the keys of its client assertions. It then authenticates with
`private_key_jwt` in each token request ([Authenticate with `private_key_jwt`](#authenticate-with-private_key_jwt)),
and it needs no redirect URI. A JWK set that does not parse, holds a private key, or has no key of
`bridge::ASSERTION_ALGORITHMS` refuses with `Error::Config`.

A request names a redirect URI of its client exactly. The one exception is the port of a loopback IP literal. A native
client picks a free port at each start, so `http://127.0.0.1:50123/callback` matches `http://127.0.0.1:33418/callback`
(RFC 8252, section 7.3). The same holds for `http://[::1]`. The name `localhost` matches
only as the same text. The redirect goes to the URI of the request, and the token request must name that URI.

## Accept clients of metadata documents

A client that you do not configure can name itself by the `https://` URL of a JSON document that describes it
([draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)).
MCP clients use this. The URL is the `client_id`. The document gives the name, the redirect URIs, and the client
authentication:

```json
{"client_id":"https://agent.example/oauth/client.json","client_name":"Build agent","redirect_uris":["http://127.0.0.1:33418/callback"]}
```

### Use the HTTPS fetch

Create one `rsauthnz-rsnetwork` fetch per bridge at startup. It shares the trust roots and memory budget across requests.
Use the `tokio` feature with I/O and time enabled. We tested Tokio on Linux x86_64, macOS arm64, and Windows x86_64.

```rust
use rsauthnz_rsnetwork::documents::Fetch;

let fetch = Fetch::new()?;
let builder = builder.documents(move |url| fetch.tokio(url));
```

For the movable pool, enable the `rsasync` feature, receive buffers, and the blocking service.
We tested this path on Linux x86_64 and macOS arm64.

```rust
use rsauthnz_rsnetwork::documents::Fetch;

let service = handle.blocking().ok_or("enable the rsasync blocking service")?.clone();
let fetch = Fetch::new()?;
let builder = builder.documents(move |url| fetch.rsasync(&service, url));
```

`Fetch::new()` reads the system roots once. To replace them, pass your DER certificates to
`Fetch::with_trust(rsnetwork::tls::Trust::Roots(&roots))`. Rebuild the fetch when the roots change.
If construction fails, check the roots before you start the site.

- **Destination.** `Egress::Public` accepts only public unicast addresses outside the special-purpose ranges.
  One refused address or more than 16 addresses stops the request. The fetch connects directly to a checked address.
- **Local development.** Declare `let mut fetch` and set `fetch.egress` to `rsauthnz_rsnetwork::documents::Egress::Loopback`.
  Every address must then be loopback. Both modes check the certificate against the original host name.
- **Request.** The fetch sends one HTTP/1.1 GET over TLS without cookies. It follows no redirect.
  Only a complete, uncompressed `200` response of at most 5 KiB gives a body and its optional `max-age`.
- **Deadline.** `fetch.timeout` defaults to five seconds for DNS, TCP, TLS, and the entire response.
  At the deadline the wait ends. A pending system lookup keeps its place until it ends.

### Supply your own fetch

Give `builder.documents` a `Send + Sync + 'static` function from `&str` to a `Send + 'static` future.
The future gives `Option<rsauthnz::auth::DocumentBody>`. Apply the same rules as the public fetch.

- Reject the [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry/) and
  [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry/) special-purpose addresses of
  [RFC 6890](https://www.rfc-editor.org/rfc/rfc6890). Check all addresses of the name.
  Connect only to a checked address from that lookup. Follow no redirect.
- Send `Accept: application/json` and no cookie.
- Read at most 5 KiB (`bridge::DOCUMENT_BYTES_MAX`), and end at a deadline that covers the body and its decoding.
- Give `Some(DocumentBody)` only for a `200` answer whose framing, content decoding, and integrity checks passed. Give
  the [`max-age`](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.1) of its `Cache-Control` field.
  Return `None` for each failure, including a truncated body that starts with complete JSON.

### How the bridge caches documents

| Rule | Value |
| --- | --- |
| Documents | At most 1,024 (`auth::DOCUMENTS_MAX`). A full cache replaces an expired document first. If none expired, it replaces the one due for refresh first |
| Life | The `max-age` of the answer, at least 5 minutes and at most 24 hours (`DOCUMENT_LIFE_MIN`, `DOCUMENT_LIFE_MAX`), and 1 hour with none (`DOCUMENT_LIFE_DEFAULT`) |
| Fetches | At most 8 at one time (`DOCUMENT_FETCHES_MAX`), and one for each URL. If a fetch cannot start, `Auth` uses an unexpired document or returns an overload error (HTTP `503` with `Retry-After: 1`) |
| A failed fetch | `Auth` uses the earlier document only if it is less than 24 hours old when the fetch ends. A failure never extends this deadline |
| A document that refuses | It removes the earlier document. No refusal stays, so the next request fetches again |

A request that finds a fresh document fetches nothing. A request that drops while its fetch runs frees its place.

On the explicit path, `bridge.document_url(form)` gives the `client_id` of an authorization query or a token request
when it names a document: the bridge has `Documents::On`, no configured client has that identifier, and it is a
document URL. Fetch it, check it with `Document::parse(&url, &body, limits)`, and give the `Document` to
`bridge.authorization` and `bridge.exchange`. Keep your own cache under the same rules.

`Document::parse` checks the URL and the body in this order, and gives the `DocumentError` of the first rule that
fails. The client fixes its document, and the next request fetches it again.

| `DocumentError` | Rule |
| --- | --- |
| `Url` | The URL is `https://`, with a host, no userinfo, a path other than `/`, no `.` or `..` segment, and no query or fragment, in at most 512 characters |
| `Fetch` | The host gave no complete body (`Auth` only) |
| `Size` | The body has at most 5 KiB |
| `Form` | The body is a JSON object within the limits, and each member that the bridge reads has its type |
| `ClientId` | `client_id` is the URL, as the same text |
| `Secret` | No `client_secret`, `client_secret_expires_at`, or private key of a JWK |
| `Redirect` | `redirect_uris` names 1 to 32 redirect URIs |
| `Name` | `client_name`, if present, passes the [text check](parser-limits.md#text-shown-to-a-person) and has at most 64 bytes. With none, the name is the host |
| `Method` | The methods name no shared secret, and name `none` or `private_key_jwt`. `private_key_jwt` needs an inline `jwks` with a key of `ES256`, `Ed25519`, or `ML-DSA-65`. A `jwks_uri` refuses |
| `Grant` | `grant_types`, if present, names `authorization_code`, and `response_types`, if present, names `code` |

The name of a document is the claim of the client. `authorization.described()` gives the host of its URL, such as
`agent.example`, and `None` for a configured client. Show that host beside the name on the consent page.

### Authenticate with `private_key_jwt`

A client with keys sends a new client assertion: a configured client with `jwks`, or a client whose document names
`private_key_jwt` in `token_endpoint_auth_methods_supported` and has a key in `jwks`. It sends a new client assertion ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)) in each token request, also in each
refresh: `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` (`bridge::ASSERTION_TYPE`) and
`client_assertion=<JWT>`. The bridge checks the assertion before any other check of the request:

| Part | Rule |
| --- | --- |
| Signature | A key of `jwks` with `ES256`, `Ed25519`, `EdDSA`, or `ML-DSA-65` (`bridge::ASSERTION_ALGORITHMS`). A `kid` selects the key when `jwks` has more than one |
| `typ` | None, `JWT`, or `client-authentication+jwt` |
| `iss`, `sub` | The `client_id` |
| `aud` | The issuer of the bridge, as its only value. The URL of the token endpoint refuses |
| `iat`, `exp` | `iat` at most 30 seconds ahead, and `exp` later than now and at most 300 seconds after `iat` (`bridge::ASSERTION_LIFETIME_MAX`) |
| `jti` | 1 to 256 bytes. The commit of the token inserts its record, so an assertion serves one request. A second use refuses with `AssertionUsed` |

The server metadata names `private_key_jwt` and these algorithms when the bridge has `Documents::On` or a configured
client with `jwks`. A client with no keys sends no assertion.

## Serve the metadata

An MCP client finds the bridge from the resource. Serve these documents with `rsauthnz_http::json`:

| Path | Body |
| --- | --- |
| `/.well-known/oauth-authorization-server` at the issuer (`rsauthnz_http::bridge::SERVER_METADATA`) | `bridge.server_metadata(authorize_url, token_url)` ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)) |
| `/.well-known/oauth-protected-resource` and the path of the resource (`rsauthnz_http::bridge::RESOURCE_METADATA`) | `bridge.resource_metadata(resource)` ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)) |

The server metadata advertises the `S256` code challenge, the `iss` parameter, the client authentication of its
clients, the scopes, and the type of the authorization details. With `Documents::On`, it names
`client_id_metadata_document_supported`. With a provider of `Builder::enterprise`, it names the JWT bearer grant in
`grant_types_supported` and `urn:ietf:params:oauth:grant-profile:id-jag` in `authorization_grant_profiles_supported`.
The resource metadata names the issuer as its authorization server.

On the short path, the route set serves both documents. Your resource can be at another host than the `Auth`, such as
`https://mcp.example/mcp`. Then send each `GET` of the path of its metadata at that host to the route set.

A resource answers a request with no valid token with
`rsauthnz_http::bridge::unauthorized(Some(metadata_url), had_token)`: `401 Unauthorized` and
`WWW-Authenticate: Bearer resource_metadata="<metadata_url>"`, with `error="invalid_token"` when the request had a token.

## Serve the authorization endpoint

1. On a `GET` of the authorization endpoint, call `bridge.authorization(query, document)` with the query of the
   request, with no `?`, and the document of its client, or `None` for a configured client. It gives an
   `Authorization`, or a `bridge::Refusal`. Answer a refusal with `rsauthnz_http::bridge::refusal(refusal)`.
2. Sign the human in first, if the request has no session. Then show the consent page: `authorization.client().name`,
   the host of `authorization.described()` for a client of a document, `authorization.resource().uri`, and the actions
   of `authorization.requested()`. A requested action from a scope value names no resource. An action from the
   authorization details names its resource.
3. When the human declines, redirect to `authorization.deny()` with `rsauthnz_http::bridge::client_redirect`. Commit
   nothing.
4. When the human approves, get a fresh user verification of the session ([Fresh user
   verification](accounts.md#fresh-user-verification)). Read the anchor of the agents of the human:
   `agents.anchor(&mut store, fresh.account(), &mut driver).await`, so the one stop of the human ends the new client
   agent too. Then propose the approval with the permissions and the deadline that the human chose:

```rust
let (proposal, plan, approved) = bridge
    .approve(
        &mut store,
        &fresh,
        &authorization,
        &[permission],
        deadline,
        &policy,
        &anchor,
        now,
        &mut random,
        &mut driver,
    )
    .await?;
let outcome = commit(proposal, plan)?;
let location = approved.release(outcome)?;
let response = rsauthnz_http::bridge::client_redirect(&location)?;
```

The grant keeps only the permissions that the policy permits the human now, as for each grant ([Issue a
grant](grants.md#issue-a-grant)). The only audience of the grant is the resource of the request. `approved.release`
gives the redirect only for the accepted commit of this approval. After `Release::Unknown`, show the active-access
page of the human, and never approve again by itself.

A refusal before the client and its redirect URI are known gets `400 Bad Request` with `{"error":"<code>"}`, because
no redirect is safe. Each later refusal goes to the redirect URI of the client with `error`, `state`, and `iss`.

## Serve the token endpoint

1. Read the form body with `rsauthnz_http::bridge::token_body(&request)`: a `POST` of
   `application/x-www-form-urlencoded` of at most 8 KiB (`bridge::REQUEST_BYTES_MAX`).
2. Call `bridge.exchange(store, body, proof, document, &issuer_handle, &policy, now, &mut random, &mut driver).await`,
   with the DPoP proof or `None`, and the document of the client or `None`. It gives a `bridge::Exchange`. The grant
   type of the body is `authorization_code` or `refresh_token`. `Auth::token` also takes the JWT bearer grant of an
   ID-JAG ([Accept an ID-JAG](#accept-an-id-jag-from-an-enterprise-identity-provider)).
3. For `Exchange::Issue(pending)`, sign `pending.to_be_signed()` with the issuer key in custody, call
   `pending.finish(&signature, &mut budget)`, and commit the proposal. `awaiting.release(outcome)` gives the
   `Token`. Answer with `rsauthnz_http::bridge::token(&token)`.
4. For `Exchange::Reference(proposal, plan, awaiting)`, a reference token, commit the proposal. Custody signs nothing.
   `awaiting.release(outcome)` gives the `Token`.
5. For `Exchange::Reused(proposal, plan, error)`, commit the proposal, and answer with
   `rsauthnz_http::bridge::token_error(&error)`. The code or a refresh token of an earlier generation was used before,
   so the commit revokes the client agent and its grant ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)).
6. Answer each error with `rsauthnz_http::bridge::token_error(&error)`.

The token response is `200 OK` with `Cache-Control: no-store` and the body of
[RFC 6749, section 5.1](https://www.rfc-editor.org/rfc/rfc6749#section-5.1):

```json
{"access_token":"…","token_type":"Bearer","expires_in":900,"refresh_token":"…","scope":"repo.read","authorization_details":[…]}
```

The operation of an exchange is a digest of the code, so two exchanges of one code commit at most once. After a lost
response, the outcome is unknown. Do not exchange the code again: a second exchange revokes the grant, and the human
approves again.

## Refresh a token

The client sends `grant_type=refresh_token`, its `refresh_token`, its `client_id`, and an optional `resource` to the
token endpoint. The answer is a token response with a new access token and a new refresh token.

- **Rotation.** Each approval has one refresh family: one record that holds the generation of the current refresh
  token. The store holds no refresh token and no digest of one. Each refresh reads the family at its version, and its
  commit writes the next generation with the new access token. So two refreshes with one token at one time commit at
  most once, and only one of them gets a token.
- **Reuse.** A refresh token of each earlier generation shows that two parties hold the family. The answer is
  `Exchange::Reused` with `Error::Refresh`: its commit revokes the client agent and its grant, and the human approves
  again (RFC 9700, section 4.14.2). Thus a thief who refreshes before the client loses the grant at the next refresh
  of the client. A refresh at the same time does not stop the revocation.
- **End.** The family ends at the grant deadline, and each refresh reads the current grant and moves the end of the
  family to its deadline. So an extension of the grant serves from the next refresh. A refresh after a revocation of
  the grant or of the client agent refuses. A restore ends each family: the client asks the human again.
- **Lost response.** After a lost response, the outcome is unknown. Do not send the same refresh token again: if the
  first refresh committed, the second use revokes the grant.

A refresh token is the base64url text of 56 bytes: its head, which is a family identifier of 16 bytes and the
generation in 8 bytes, and the HMAC-SHA256 tag of the refresh key over the head. The tag proves that the bridge issued
the token, so only a real token of an earlier generation revokes a grant. A text with a wrong tag refuses before any
read, and revokes nothing. The bridge reads and writes a token with the secret kernels of rscodec, which have
data-independent timing, and keeps it in memory that clears. A refresh costs one HMAC-SHA256 tag, one keyed read of
the family, one read of two keys, and its commit.

## Accept an ID-JAG from an enterprise identity provider

An ID-JAG ([draft-ietf-oauth-identity-assertion-authz-grant-06](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/06/))
is a JWT that an enterprise identity provider signs for the bridge. With it, a client of the enterprise gets a token
with no redirect. The ID-JAG authenticates the owner. It does not approve a grant.

Before you start:

- The provider is a provider of `Builder::identity_providers`, and the person signed in with it once, so a provider
  link names the account.
- The client is a configured client with `jwks`, or a client of a metadata document with `private_key_jwt`. The bridge
  takes no ID-JAG from a public client.

1. Name the provider: `Builder::enterprise(Enterprise { issuer, preapproval })`. `issuer` is the identifier of the
   provider in its `oidc::Config`.
2. Serve the token endpoint with `Auth::token`, as for a code.
3. The client sends `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` (`bridge::JWT_BEARER`),
   `assertion=<ID-JAG>`, and its client assertion. A `client_id`, if present, names the client of the ID-JAG.

`Auth::token` checks the ID-JAG (`oidc::Issuer::verify_id_jag`):

| Part | Rule |
| --- | --- |
| `typ` | `oauth-id-jag+jwt` |
| Signature | A key of the provider, with an algorithm of its ID-token list. An unknown key takes one refresh of the key set |
| `iss` | A provider of `Builder::enterprise` |
| `aud` | The issuer of the bridge, as its only value |
| `client_id` | The client of the request |
| `resource` | One configured resource |
| `iat`, `exp` | `iat` at most 60 seconds ahead, and `exp` later than now and at most 300 seconds after `iat` (`oidc::ID_JAG_LIFETIME_MAX`) |
| `jti` | One token request. A second use refuses with `IdJagUsed` |
| `tenant` | The tenant of a provider of one tenant of shared discovery |
| `cnf` | A `jkt` that the DPoP proof of the request proves |

Then the issuer and the subject find the account through its provider link. The token comes from one of these:

- **A live grant.** The live grant of the client agent of the owner and the client covers the resource.
- **A pre-approval.** With no live grant, a provider with a `preapproval` lets the policy decide. The policy must permit
  `rsauthnz:bridge.preapprove` (`bridge::PREAPPROVE`) for the owner on `rsauthnz.client:<client_id>`. The grant takes
  the permissions of the pre-approval whose action a `scope` of the ID-JAG names, and keeps only what the owner holds
  now. It ends at the end of the permit. One commit writes the client agent, the grant, and the token. Its audit names
  the owner and `rsauthnz:bridge.preapprove`.
- **Neither.** The request refuses with `access_denied` (`Error::Denied`). The owner approves the client once with the
  authorization code flow.

The response has no refresh token (draft section 4.4.4). For the next token, the client gets a new ID-JAG. After a lost
response, the ID-JAG is spent: the client gets a new one.

This configuration names an Okta authorization server. It has not run against Okta. The checks ran against a test
provider that signs with Ed25519.

```rust
use rsauthnz::bridge::Enterprise;

let builder = builder.enterprise(Enterprise {
    issuer: "https://example.okta.com/oauth2/default".into(),
    preapproval: None,
});
```

## Check a request at the resource

1. Read the token with `rsauthnz_http::bridge::bearer_token(&request)`: the text after `Bearer ` of one
   `Authorization` field. No token gets `unauthorized(Some(metadata_url), false)`.
2. Verify it with the profile of the resource:
   `bridge::bearer(token, &bridge.profile(issuer_key, resource)?, now, &mut budget)`. It gives the `Evidence` of a
   bearer token (`Method::Bearer`).
3. Call `authz::check_agent(&grants, store, &evidence, &action, &resource, &policy, now).await`, and continue as for
   each agent ([Check the request of an agent](authorization.md#check-the-request-of-an-agent)).

The check accepts a bearer token only for a client agent. A bearer token that names an enrolled agent refuses with
`grant::Error::Holder`, because an enrolled agent proves its key at each request.

## Introspect a reference token

The resource server of a `Format::Reference` resource authenticates to the introspection endpoint
([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) with a secret of 256 bits. The bridge keeps only its digest.

1. Make the secret once: `let (secret, digest) = bridge::introspection_secret(&mut random)?`. Give `secret` (43
   characters) to the resource server, and put `digest` in the resource: `Format::Reference { introspection: digest }`.
2. The resource server sends `POST /oauth/introspect` with the form body `token=<access token>` and the HTTP Basic
   credentials of [RFC 6749, section 2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1): the form encoding of
   the resource URI, a colon, and the secret, in base64.
3. Read the body with `rsauthnz_http::bridge::token_body(&request)` and the credentials with
   `rsauthnz_http::bridge::authorization(&request)`. Call
   `bridge.introspect(store, authorization, body, &policy, now).await`, or `auth.introspect(authorization, body).await`
   on the short path. Answer with JSON and `Cache-Control: no-store`, or with
   `rsauthnz_http::bridge::token_error(&error)` for an error.

The answer is active only for a reference token of the audience of that resource, before its end, whose client agent
and grant are current:

```json
{"active":true,"token_type":"Bearer","iss":"…","sub":"…","aud":"https://docs.example/api","exp":…,"iat":…,"jti":"…","client_id":"…","act":{"sub":"…"},"scope":"repo.read","authorization_details":[…]}
```

`token_type` is `DPoP` for a token that a DPoP key binds, and `cnf` names the thumbprint of the key: check the proof of
each request against it. Each other token, also a revoked one or one of another resource, gives `{"active":false}`. A
caller with no credentials, or with a wrong secret, gets `401` with `WWW-Authenticate: Basic` (`Error::Unauthorized`).
The endpoint has no other answer about the token, so a resource learns nothing about the tokens of another resource.

## Bind a token to a key of the client (DPoP)

A client that supports DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) signs a proof with its own key for
each request. A token that a key binds serves only with a new proof of that key, so a stolen token gives nothing to a
thief who has no key.

1. At the token endpoint, read the `DPoP` field with `rsauthnz_http::bridge::dpop_proof(&request)`, and check it:
   `jose::dpop::Proof::check(proof, "POST", token_url, None, now, &mut budget)`. Give the proof to
   `bridge.exchange(store, body, Some(&proof), …)`.
2. The token binds the key by its JWK SHA-256 thumbprint (RFC 7638) in `cnf.jkt`: member 323 of the `cnf` claim of a
   native token, and `"cnf":{"jkt":…}` of a JWT. The response has `"token_type":"DPoP"`.
3. For a code, the refresh family takes the key too. Each refresh of that family needs a proof of the same key:
   no proof, or a proof of another key, refuses with `Error::Binding` and takes nothing.
4. At the resource, read the token with `rsauthnz_http::bridge::dpop_token(&request)`, the text after `DPoP `, and the
   proof with `dpop_proof`. Check the proof for the method of the request, its URI with no query, and the token:
   `Proof::check(proof, method, uri, Some(token), now, &mut budget)`. Then
   `bridge::dpop(store, token, &proof, &profile, now, &mut budget).await` checks that the token binds the key of the
   proof, inserts the record of the proof, and gives the `Evidence`. Give it to `authz::check_agent`.

The URI of a check is the origin of the resource in your configuration and the path of the request. It is never the
`Host` of the request, which a proxy can change. A proof has `typ` `dpop+jwt`, its key in `jwk`, the method in `htm`,
the URI in `htu`, an `iat` at most 60 seconds old (`dpop::AGE_MAX`) and at most 30 seconds ahead (`dpop::SKEW`), a
`jti`, and at the resource the digest of the token in `ath`. The bridge accepts `ES256`, `Ed25519`, `EdDSA`, and `ML-DSA-65`
(`dpop::ALGORITHMS`) and names them in its metadata. A proof of ES256 or Ed25519 gives no post-quantum guarantee.

Each proof serves once. At the token endpoint, the commit of the token inserts its record, so a request that does
not commit leaves the proof unused. At the resource, the replay store inserts its record before the evidence comes
out. Its identity is the key and the `jti`, so a client never uses up the identities of another. A token that a key
binds refuses as a bearer token (`credential::Error::Bearer`). The `WWW-Authenticate` value of the resource names both
schemes: `Bearer` with the address of the metadata, and `DPoP` with its algorithms.

## Errors

Each refusal is a `bridge::Error`. `error.code()` gives its OAuth error code. No error holds a code, a verifier, a
token, or a byte of the request.

| Error | OAuth code | Cause |
| --- | --- | --- |
| `Malformed` | `invalid_request` | The request is not form encoding within its bound, repeats or lacks a parameter, or has a `state` over 512 bytes |
| `Client` | `invalid_client` | The client is not a configured client or the client of its document, or a client that needs no assertion sends one. The token endpoint answers `401` |
| `Document(error)` | `invalid_client` | The metadata document of the client refused (`bridge::DocumentError`) |
| `Assertion(error)` | `invalid_client` | The client assertion of a `private_key_jwt` client is missing or refused: the `jose::Error` names the cause |
| `AssertionUsed` | `invalid_client` | The client assertion was used before, or is from before the replay floor of the store. Make a new assertion |
| `Unauthorized` | `invalid_client` | The caller of introspection gave no HTTP Basic credentials of a resource of reference tokens, or a wrong secret. The endpoint answers `401` with `WWW-Authenticate: Basic` |
| `Redirect` | `invalid_request` | The redirect URI is not a redirect URI of the client, or not the redirect URI of the code |
| `ResponseType` | `unsupported_response_type` | The response type is not `code` |
| `GrantType` | `unsupported_grant_type` | The grant type is not a grant type of the bridge |
| `Challenge` | `invalid_request` | The code challenge is missing, or its method is not `S256` |
| `Target` | `invalid_target` | The resource is missing, or is not a resource of the request or of the grant |
| `Scope` | `invalid_scope` | A scope value is not a configured scope |
| `Details` | `invalid_authorization_details` | The authorization details are not of the type `resource_actions` within the limits |
| `Code` | `invalid_grant` | The code is unknown, ended, used, or of another client. A restore ends each code |
| `Verifier` | `invalid_grant` | The code verifier is not of RFC 7636, or its digest is not the code challenge |
| `Dpop(error)` | `invalid_dpop_proof` | The DPoP proof refused its checks: its header, key, signature, method, URI, time, or `ath` (`jose::dpop::Error`) |
| `ProofUsed` | `invalid_dpop_proof` | The DPoP proof was used before, is from before the replay floor of the store, or ends before the store can record it. Make a new proof |
| `ProofBusy` | `invalid_dpop_proof` | The store has no room for the record of the proof now. Send the request again later with a new proof. At the token endpoint, which commits the record with the token, `Auth` gives `Error::Overload` instead, and the route set answers `503` with `Retry-After: 1` |
| `Binding` | `invalid_dpop_proof` | The token or the refresh token binds a DPoP key, and the request proves another key or none, or the token binds no key |
| `Refresh` | `invalid_grant` | The refresh token is not the current token of an open family of the client: its tag does not verify, or it is unknown, ended, used, or of another client. A token of an earlier generation revokes the grant |
| `Grant(error)` | `invalid_grant` | The grant refused: its deadline passed, the policy changed, or a revocation ended it ([Errors](grants.md#errors)) |
| `IdJag(error)` | `invalid_grant` | The ID-JAG refused, or names an issuer that the bridge does not trust, a resource that it does not serve, or another client. Get a new ID-JAG |
| `IdJagUsed` | `invalid_grant` | The ID-JAG was used before, or is from before the replay floor of the store. Get a new ID-JAG |
| `Unlinked` | `access_denied` | The issuer and the subject of the ID-JAG link no account. The person signs in with the provider once |
| `Denied` | `access_denied` | The client agent of the owner has no live grant of the resource, and no pre-approval applies. The owner approves the client with the authorization code flow |
| `Token`, `Credential(error)`, `Jwt(error)` | `invalid_token` | The token is not of its form, or its credential or JWT refused |
| `Time`, `Record`, `Driver`, `Transition` | `server_error` | The reading, a record, the commit driver, or the proposal refused. `error.recovery()` gives the recovery |
| `Dit` | `server_error` | This build on this CPU cannot handle a refresh token with data-independent timing |

## Operations

| Operation | Gives |
| --- | --- |
| `Bridge::new(grants, issuer, refresh_key, clients, resources, scopes, documents)` | The bridge, with `Documents::On` or `Documents::Off` |
| `bridge.with_enterprise(providers)` | The bridge that also takes the ID-JAGs of each `Enterprise` provider |
| `bridge.document_url(form)`, `bridge.document_url_of(client_id)` | The URL of the metadata document of the client of a query or a token request, or of `client_id`, or `None` |
| `Document::parse(url, body, limits)` | The checked `Document`, or a `DocumentError` |
| `bridge.authorization(query, document)` | The checked `Authorization`, or a `Refusal` |
| `auth.authorization_request(query).await` | On the short path: the document first when it is due, then the `Authorization` or the `Refusal` |
| `bridge.approve(store, &fresh, &authorization, &permissions, deadline, &policy, &anchor, now, &mut random, &mut driver).await` | The proposal of the approval and its `Approved`. Each permission is one decision of the policy, which can read records |
| `approved.release(outcome)` | The redirect to the client |
| `authorization.deny()` | The redirect with `access_denied` |
| `bridge.exchange(store, body, proof, document, &issuer, &policy, now, &mut random, &mut driver).await` | An `Exchange` of a code or of a refresh token, with the DPoP proof `proof` or `None`, and the document of the client or `None` |
| `issuer.verify_id_jag(token, bridge.issuer(), now)` | The checked `oidc::IdJag` of a provider |
| `bridge.assert(store, body, &id_jag, &owner, &linked, &anchor, proof, document, &issuer, &policy, now, &mut random, &mut driver).await` | An `Exchange` of an ID-JAG, with no refresh token. `Auth::token` gives `owner`, `linked`, and `anchor` from the provider link |
| `jose::dpop::Proof::check(proof, method, uri, token, now, &mut budget)` | The checked DPoP `Proof` of a request, with the thumbprint of its key |
| `pending.finish(&signature, &mut budget)` | The proposal of the exchange and its `Awaiting` |
| `awaiting.release(outcome)` | The `Token` |
| `token.json()` | The body of the token response, with the refresh token when the grant gives one. `Error::Dit` with no data-independent timing |
| `bridge::introspection_secret(&mut random)` | The introspection secret of a resource of reference tokens, and its digest |
| `bridge.introspect(store, authorization, body, &policy, now).await` | The introspection answer for a reference token, or `Error::Unauthorized` |
| `bridge.profile(issuer_key, resource)` | The profile that verifies the native tokens of the resource |
| `bridge::bearer(token, &profile, now, &mut budget)` | The `Evidence` of a native token that no key binds |
| `bridge::dpop(store, token, &proof, &profile, now, &mut budget).await` | The `Evidence` of a native token that the key of `proof` binds, after the replay insert of the proof |
| `bridge.server_metadata(authorize_url, token_url)`, `bridge.resource_metadata(resource)` | The metadata documents |
| `bridge::challenge(Some(metadata_url), had_token)` | The value of `WWW-Authenticate`. `None` is for a site with no metadata |

`authorization`, `document_url`, the releases, and the metadata are in the `Parse` cost class. `Document::parse` is in
the `Verify` class: one bounded JSON read, the text check of the name, and the check of each P-256 key. `approve`,
`exchange`, `bearer`, and `introspect` are in the `Verify` class too ([Admit rsauthnz work](admission.md)):

- An approval is one policy decision for each permission, and its commit.
- An exchange is one keyed lookup, one read of two keys, and its commit.
- A check is one signature check of the issuer key at the first use of the token ([Check an artifact
  again](verification.md#check-an-artifact-again)). A later check has none.
- An introspection is one digest, one keyed read of the token, and one read of two keys.

## Interoperability

On 2026-12-10, the MCP TypeScript SDK (`@modelcontextprotocol/client` 2.4.0, Node 26.15.0, macOS on arm64) got a token
of the bridge for its metadata document and called an MCP resource of the site. The site ran the route set on the
memory binding, behind HTTPS with a test certificate. Each request of the client, in order:

| Request | Answer |
| --- | --- |
| `POST /mcp` with no token | `401` with `resource_metadata` |
| `GET /.well-known/oauth-protected-resource/mcp` | `200` |
| `GET /.well-known/oauth-authorization-server` | `200`, with `client_id_metadata_document_supported` |
| The browser goes to `/oauth/authorize` with the URL of the document as `client_id`, PKCE `S256`, `scope`, and `resource` | The owner approves with a passkey. The redirect has the code and `iss` |
| `POST /oauth/token` with the code and the code verifier | `200` |
| `POST /mcp` (`initialize`, `tools/list`, and `tools/call`) with the token | `200` |

The client checked `iss` and the authorization server of the callback (SEP-2352). The test
`the_mcp_typescript_sdk_gets_a_token_and_calls_the_resource` of `rsauthnz-http/tests/agents/mcp.rs` repeats the run.
It needs Node and the client, so `cargo xtask test` skips it. Its comment gives the command.

## Security

- The token response and each response of the endpoints have `Cache-Control: no-store`. `Debug` of a `Token` shows
  the length of its access token, never a token.
- A code travels only in the redirect, an access token only in a response body and an `Authorization` field, and a
  refresh token only in a response body and a token request. Never put one in a log or a URL of your own.
- PKCE binds the code to the client that started the request, and the redirect URI must match exactly, except for the
  port of a loopback IP literal.
- The bridge fetches no URL. Your host fetches each metadata document under its own egress policy, so a `client_id`
  cannot make the bridge reach your network. The consent page shows the host of the document beside the name that the
  client claims.
- The `iss` parameter in each redirect lets a client that uses several authorization servers detect a mix-up.
- A native token gives access only while its grant and the authority of its owner hold. A JWT gives access until it
  ends at its verifier outside the family: choose `Native` where the resource server can read the store. A reference
  token gives access only while the introspection of its resource reads the current grant.
- The store holds the digest of each reference handle, never the handle, at the key of its record.

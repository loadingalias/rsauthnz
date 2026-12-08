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
approval, and the token endpoint, and `routes.agent` checks a bearer token for the site. This page gives the explicit
path, on the same mechanisms.

## How the bridge works

Each approval makes one **client agent**: an agent identity with no key, named by the client identifier
(`agent::Holder::Client`), and owned by the human who approves. The approval also writes the grant of the client
agent. So the active-access page lists each connection apart, and a revocation of one leaves the others.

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
| Client authentication | None (`token_endpoint_auth_methods_supported: ["none"]`): PKCE binds the code to the client |
| Clients | Configured clients only |
| Refresh tokens | One for each token response. Each refresh replaces it, and it ends at the grant deadline |

## Formats and the revocation window

The configuration of each resource selects the format of its tokens (`bridge::Format`):

| Format | For | A revocation takes effect |
| --- | --- | --- |
| `Native` | A resource server that verifies with rsauthnz and reads the store | At the next request: the check reads the current grant |
| `Jwt` | A resource server outside the family, with a JWT library | When the token ends: its verifier has no store. This is the residual revocation window, at most 15 minutes |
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

A JWT access token and the introspection of a reference token name no action with a [budget](grants.md#set-a-budget).
Their resource server commits no charge through the store of the authority, so it must never admit such an action. A
native token names it: the application checks the token and charges the budget in the commit of each operation.

The authorization details have the type `resource_actions` (`bridge::DETAILS_TYPE`), one object for each resource:

```json
[{"type":"resource_actions","identifier":"acme:repo-x","actions":["acme:repo.read"]}]
```

## Configure the bridge

Build one `Bridge` from the grants of the authority, the issuer URI, and the clients, resources, and scopes. Each value
comes from the configuration of the host, never from a request.

```rust
use rsauthnz::bridge::{Bridge, Client, Format, Resource, Scope};
use rsauthnz::grant::Grants;
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;

let grants = Grants::new(Id::new("acme", "agents")?, Limits::default());
let client = Client {
    id: "https://claude.example/oauth/client.json".into(),
    name: "Claude".into(),
    redirects: vec!["http://127.0.0.1:33418/callback".into()],
};
let mcp = Resource {
    uri: "https://mcp.acme.example/mcp".into(),
    audience: Id::new("acme", "mcp")?,
    format: Format::Native,
};
let read = Scope { name: "repo.read".into(), action: Id::new("acme", "repo.read")? };
let bridge = Bridge::new(grants, "https://acme.example", refresh_key, vec![client], vec![mcp], vec![read])?;
```

`refresh_key` is the secret key of the refresh tokens: 32 random bytes that custody keeps, the same on each server of
the authority. A new key ends each refresh token of the earlier key. `Auth` derives it from its site secret.

`Bridge::new` refuses with `Error::Issuer` for an issuer that is not `https://` with no query and no fragment. It
refuses with `Error::Config` for no client or no resource, more than 32 of a kind (`CONFIGURED_MAX`), or a value that
is not of its form or is there twice. A redirect URI is `https://`, or `http://` on a loopback address for a native
application ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252), section 7.3). A resource URI is `https://`.

## Serve the metadata

An MCP client finds the bridge from the resource. Serve these documents with `rsauthnz_http::json`:

| Path | Body |
| --- | --- |
| `/.well-known/oauth-authorization-server` at the issuer (`rsauthnz_http::bridge::SERVER_METADATA`) | `bridge.server_metadata(authorize_url, token_url)` ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)) |
| `/.well-known/oauth-protected-resource` and the path of the resource (`rsauthnz_http::bridge::RESOURCE_METADATA`) | `bridge.resource_metadata(resource)` ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)) |

The server metadata advertises the `S256` code challenge, the `iss` parameter, no client authentication, the scopes,
and the type of the authorization details. The resource metadata names the issuer as its authorization server.

A resource answers a request with no valid token with `rsauthnz_http::bridge::unauthorized(metadata_url, had_token)`:
`401 Unauthorized` and `WWW-Authenticate: Bearer resource_metadata="<metadata_url>"`, with `error="invalid_token"`
when the request had a token.

## Serve the authorization endpoint

1. On a `GET` of the authorization endpoint, call `bridge.authorization(query)` with the query of the request, with no
   `?`. It gives an `Authorization`, or a `bridge::Refusal`. Answer a refusal with
   `rsauthnz_http::bridge::refusal(refusal)`.
2. Sign the human in first, if the request has no session. Then show the consent page: `authorization.client().name`,
   `authorization.resource().uri`, and the actions of `authorization.requested()`. A requested action from a scope
   value names no resource. An action from the authorization details names its resource.
3. When the human declines, redirect to `authorization.deny()` with `rsauthnz_http::bridge::client_redirect`. Commit
   nothing.
4. When the human approves, get a fresh user verification of the session ([Fresh user
   verification](accounts.md#fresh-user-verification)). Then propose the approval with the permissions and the deadline that the human chose:

```rust
let (proposal, plan, approved) = bridge.approve(
    &fresh,
    &authorization,
    &[permission],
    deadline,
    &policy,
    now,
    &mut random,
    &mut driver,
)?;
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
2. Call `bridge.exchange(store, body, &issuer_handle, &policy, now, &mut random, &mut driver).await`. It gives a
   `bridge::Exchange`. The grant type of the body is `authorization_code` or `refresh_token`.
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

## Check a request at the resource

1. Read the token with `rsauthnz_http::bridge::bearer_token(&request)`: the text after `Bearer ` of one
   `Authorization` field. No token gets `unauthorized(metadata_url, false)`.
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

The URI of a check is the origin of your configuration and the path of the request, never the `Host` of the request,
which a proxy can change. A proof has `typ` `dpop+jwt`, its key in `jwk`, the method in `htm`, the URI in `htu`, an
`iat` at most 60 seconds old (`dpop::AGE_MAX`) and at most 30 seconds ahead (`dpop::SKEW`), a `jti`, and at the
resource the digest of the token in `ath`. The bridge accepts `ES256`, `Ed25519`, `EdDSA`, and `ML-DSA-65`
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
| `Client` | `invalid_client` | The client is not a configured client. The token endpoint answers `401` |
| `Unauthorized` | `invalid_client` | The caller of introspection gave no HTTP Basic credentials of a resource of reference tokens, or a wrong secret. The endpoint answers `401` with `WWW-Authenticate: Basic` |
| `Redirect` | `invalid_request` | The redirect URI is not a redirect URI of the client, or not the redirect URI of the code |
| `ResponseType` | `unsupported_response_type` | The response type is not `code` |
| `GrantType` | `unsupported_grant_type` | The grant type is not `authorization_code` or `refresh_token` |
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
| `Token`, `Credential(error)`, `Jwt(error)` | `invalid_token` | The token is not of its form, or its credential or JWT refused |
| `Time`, `Record`, `Driver`, `Transition` | `server_error` | The reading, a record, the commit driver, or the proposal refused. `error.recovery()` gives the recovery |
| `Dit` | `server_error` | This build on this CPU cannot handle a refresh token with data-independent timing |

## Operations

| Operation | Gives |
| --- | --- |
| `Bridge::new(grants, issuer, refresh_key, clients, resources, scopes)` | The bridge |
| `bridge.authorization(query)` | The checked `Authorization`, or a `Refusal` |
| `bridge.approve(&fresh, &authorization, &permissions, deadline, &policy, now, &mut random, &mut driver)` | The proposal of the approval and its `Approved` |
| `approved.release(outcome)` | The redirect to the client |
| `authorization.deny()` | The redirect with `access_denied` |
| `bridge.exchange(store, body, proof, &issuer, &policy, now, &mut random, &mut driver).await` | An `Exchange` of a code or of a refresh token, with the DPoP proof `proof` or `None` |
| `jose::dpop::Proof::check(proof, method, uri, token, now, &mut budget)` | The checked DPoP `Proof` of a request, with the thumbprint of its key |
| `pending.finish(&signature, &mut budget)` | The proposal of the exchange and its `Awaiting` |
| `awaiting.release(outcome)` | The `Token` |
| `token.json()` | The body of the token response, with the refresh token. `Error::Dit` with no data-independent timing |
| `bridge::introspection_secret(&mut random)` | The introspection secret of a resource of reference tokens, and its digest |
| `bridge.introspect(store, authorization, body, &policy, now).await` | The introspection answer for a reference token, or `Error::Unauthorized` |
| `bridge.profile(issuer_key, resource)` | The profile that verifies the native tokens of the resource |
| `bridge::bearer(token, &profile, now, &mut budget)` | The `Evidence` of a native token that no key binds |
| `bridge::dpop(store, token, &proof, &profile, now, &mut budget).await` | The `Evidence` of a native token that the key of `proof` binds, after the replay insert of the proof |
| `bridge.server_metadata(authorize_url, token_url)`, `bridge.resource_metadata(resource)` | The metadata documents |
| `bridge::challenge(metadata_url, had_token)` | The value of `WWW-Authenticate` |

`authorization`, the releases, and the metadata are in the `Parse` cost class. `approve`, `exchange`, `bearer`, and
`introspect` are in the `Verify` class: an approval is one policy decision for each permission and its commit, an
exchange is one keyed lookup, one read of two keys, and its commit, a check is one signature check of the issuer key,
and an introspection is one digest, one keyed read of the token, and one read of two keys. See [Admit rsauthnz
work](admission.md).

## Security

- The token response and each response of the endpoints have `Cache-Control: no-store`. `Debug` of a `Token` shows
  the length of its access token, never a token.
- A code travels only in the redirect, an access token only in a response body and an `Authorization` field, and a
  refresh token only in a response body and a token request. Never put one in a log or a URL of your own.
- PKCE binds the code to the client that started the request, and the redirect URI must match exactly.
- The `iss` parameter in each redirect lets a client that uses several authorization servers detect a mix-up.
- A native token gives access only while its grant and the authority of its owner hold. A JWT gives access until it
  ends at its verifier outside the family: choose `Native` where the resource server can read the store. A reference
  token gives access only while the introspection of its resource reads the current grant.
- The store holds the digest of each reference handle, never the handle, at the key of its record.

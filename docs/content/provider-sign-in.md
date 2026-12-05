# Sign in with an identity provider

A human signs in through an external OpenID Connect provider. The relying party of module `rsauthnz::oidc` verifies
the answer of the provider and gives federated evidence: the issuer, the subject, and the statements of the provider
about the authentication. The engine does no I/O: your host sends each request, with its own deadline, and gives back
the complete result or a typed failure.

The engine verifies the provider. The site commits the sign-in, the sign-up, or the link, which consumes the
transaction ([Link provider identities to accounts](account-linking.md)).

## The flow

The flow is the authorization code flow of [OpenID Connect Core
1.0](https://openid.net/specs/openid-connect-core-1_0.html), with PKCE S256, `state`, and `nonce`. Implicit and
hybrid flows have no API.

1. **Start.** The commit writes a one-use login transaction. The browser gets a cookie with the 32-byte secret of the
   transaction, and goes to the authorization endpoint of the provider.
2. **Callback.** The provider sends the browser back to the redirect URI of the issuer. The engine checks the response
   against the transaction of the cookie, and gives the token request.
3. **Token request.** Your host sends the token request to the token endpoint, and gives the response to the engine.
4. **Finish.** The engine verifies the ID token with the keys and the algorithm list of the issuer, and gives the
   evidence.
5. **Commit.** The site commits the transition of the intent of the start, which consumes the transaction.

The issuer of a callback comes only from its transaction, never from the response or the ID token. Each issuer has its
own redirect URI, and the `iss` response parameter ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)) must name the
issuer of the transaction. These two checks stop a mix-up: a response of one provider that comes to the transaction of
another provider refuses before its code goes to a token endpoint.

The transaction record holds no secret. `state`, `nonce`, and the PKCE verifier each are an HMAC-SHA256 tag of the
secret in the cookie. So a response in another browser refuses, which stops a login cross-site request forgery.

## Before you start

- A commit driver on a storage binding ([Storage contract](storage.md)).
- For each provider: its issuer identifier, a client ID and a client secret that the provider registered, and the
  algorithms that you accept for its ID tokens. Each value comes from your configuration, never from a request.
- A redirect URI for each issuer, which no other issuer of the relying party has.
- For a provider with OpenID Connect Discovery, such as Google, Microsoft Entra, Okta, or Keycloak: HTTPS fetches with
  your own client, deadline, and egress policy. For a provider with no discovery: its authorization and token
  endpoints and its JWK set.

## Configure the issuers

Make each issuer from a `Config`, then make the relying party. `metadata` selects the source of the endpoints and the
keys:

- `Metadata::Discovery(freshness)`: the recommended source. Your host fetches the discovery document of the configured
  issuer, then the JWK set at its `jwks_uri` ([Keep the metadata and the keys fresh](#keep-the-metadata-and-the-keys-fresh)).
  A rotation of the keys of the provider needs no change of your configuration.
- `Metadata::Static { authorization_endpoint, token_endpoint, iss_parameter, key_set }`: values of your configuration.
  The keys change only with the configuration, so use it only for a provider whose keys you pin.

This example is also the example of the `rsauthnz::oidc` module documentation, and `cargo xtask test` runs it:

```rust
use core::time::Duration;

use rsauthnz::crypto::Algorithm;
use rsauthnz::id::Id;
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{ClientAuth, Config, Issuer, Metadata, Refresh, RelyingParty, ResponseMode};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::trust::Freshness;

// Discovery and the key set end after one hour, and a failed fetch waits 60 seconds.
let freshness = Freshness {
    max_age: Duration::from_secs(3600),
    uncertainty: Duration::from_secs(5),
    propagation: Duration::from_secs(3605),
    retry: Duration::from_secs(60),
};
let config = Config {
    issuer: "https://accounts.example",
    client_id: "app-client",
    client_auth: ClientAuth::Basic("the client secret"),
    redirect_uri: "https://app.example/oidc/accounts",
    response_mode: ResponseMode::Query,
    algorithms: &[Algorithm::Es256, Algorithm::Rs256],
    metadata: Metadata::Discovery(freshness),
};
let issuer = Issuer::new(&config, Limits::default())?;
let mut rp = RelyingParty::new(Id::new("acme", "oidc")?, vec![issuer], Limits::default())?;

// The first fetch is the discovery document of the configured issuer.
let now = Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
let Refresh::Fetch(fetch) = rp.refresh("https://accounts.example", now)? else {
    panic!("a fetch is due");
};
assert_eq!(fetch.url(), "https://accounts.example/.well-known/openid-configuration");
```

| Field | Value |
| --- | --- |
| `issuer` | `https://`, a host, and an optional path, with no query and no fragment |
| `client_id` | The client ID: 1 to 2,048 bytes of visible ASCII or the space |
| `client_auth` | `ClientAuth::Basic(secret)` for `client_secret_basic`, the default of OpenID Connect, or `ClientAuth::Post(secret)` for `client_secret_post` |
| `redirect_uri` | `https://`, with no fragment. Each issuer has its own |
| `response_mode` | `ResponseMode::Query`, or `ResponseMode::FormPost` for a `POST` of the response |
| `algorithms` | The algorithms that you accept for the ID tokens: 1 to `ALGORITHMS_MAX` (4). Discovery can only narrow the list: an ID token of an algorithm that the list or the discovery document lacks refuses, also when the key set holds its key |
| `metadata` | `Metadata::Discovery(freshness)`, or `Metadata::Static` with the fields below |
| `authorization_endpoint`, `token_endpoint` (static) | `https://`, with an optional query and no fragment |
| `iss_parameter` (static) | `IssParameter::Required` if the metadata of the provider has `authorization_response_iss_parameter_supported`, else `IssParameter::Optional`. A response that has `iss` is compared in both cases |
| `key_set` (static) | The JWK set of the provider ([Verify and sign JOSE tokens](jose.md)). It must give a key for each algorithm of the list, else `Issuer::new` refuses with `Error::Keys` |

`freshness` follows the rules of [Choose the times](trust-snapshots.md#choose-the-times): `Issuer::new` refuses other
times with `Error::Trust(trust::Error::Freshness)`. `RelyingParty::new` refuses two issuers with one issuer identifier
or one redirect URI. A relying party has at most `ISSUERS_MAX` (32) issuers.

## Keep the metadata and the keys fresh

An issuer of `Metadata::Discovery` has two fetched documents: its discovery document at
`{issuer}/.well-known/openid-configuration`, and its JWK set at the `jwks_uri` of that document. Each one ends
`max_age` after the start of its fetch, as a [key set](trust-snapshots.md#refresh-the-key-set-of-an-outside-issuer)
does. A start, a callback, and a finish refuse with `Error::Trust(trust::Error::Missing)` or
`Error::Trust(trust::Error::Stale)` while a document is missing or ended. Share the relying party in an `RwLock`:
`refresh`, `unknown_key`, and `install` take the write lock, and never across a fetch.

1. Call `rp.refresh(issuer, now)` before each start, or on a timer. It gives `Refresh::Fetch(fetch)` when a document is
   due: with none installed, and after half of its maximum age. The discovery document comes first.
2. Fetch `fetch.url()` with a `GET`. Give the result to `rp.install(fetch, fetched, now)`: `Ok(Fetched { status, body })`
   only for the complete body, or the typed failure, as for the [token request](#send-the-token-request).
3. On `Refresh::Pending`, a fetch is in flight, or the last one failed less than `retry` ago. On `Refresh::Fresh`, each
   document is fresh. Fetch nothing.

A discovery document installs only when its `issuer` is the configured issuer, its `authorization_endpoint`,
`token_endpoint`, and `jwks_uri` are `https://` addresses, and its `id_token_signing_alg_values_supported` names an
algorithm of your list. Its `authorization_response_iss_parameter_supported` sets the `iss` check. A refusal, a status
other than `200`, and a failed fetch keep the installed document and wait `retry` before the next fetch. The key set
comes only from the `jwks_uri` of the installed document: a token that names a key URL (`jku`, `x5u`) refuses.

When the provider rotates its keys, the first ID token of the new key gives `Error::UnknownKey` at the finish:

1. Call `rp.unknown_key(issuer, now)`. It gives `Refresh::Fetch(fetch)` unless a fetch of the key set started less than
   `retry` ago, so a flood of tokens with unknown keys makes at most one fetch in each `retry`. On `Refresh::Pending`,
   refuse the sign-in: the human starts again.
2. Fetch and install the key set, then call `exchange.finish(&rp, fetched, now)` again with the same token response. A
   second `Error::UnknownKey` refuses the sign-in.

Choose `retry` short enough for a rotation to verify soon, such as 60 seconds: the first token of a new key verifies at
most `retry` after the last fetch of the set.

## Start a sign-in

1. Call `rp.start(issuer, intent, max_age, now, random)`. The transaction holds the `Intent`, so its callback serves
   only that intent:
   - `Intent::SignIn(site)`: a sign-in to the account that links the provider identity.
   - `Intent::SignUp(site, user)`: a sign-in that makes the account of `user` when no account links the identity. The
     display name of `user` passes the [text check](parser-limits.md#text-shown-to-a-person), else the start refuses
     with `Error::Name`. Check its name with `site_rp.find` first: the callback commit claims it, and a name that
     another account holds refuses there.
   - `Intent::Link(&access)`: a link of the identity to the signed-in account of the session `access`.

   `site` is the workload principal of your site, which the audit of a sign-in or a sign-up start names. The audit of a
   link start names the account. `max_age` asks for an authentication no older than it, or `None`. A `max_age` of at
   most `FRESH_MAX` (300 seconds) makes the sign-in a fresh user verification of its account ([Fresh user
   verification](accounts.md#fresh-user-verification)).
2. Commit the proposal with its plan. Call `login.release(&outcome)`. For the accepted commit it gives the `Binding` and
   the address of the authorization request. Another outcome releases nothing: start again.
3. Set the 32 bytes of `binding.as_bytes()` in a `__Host-` cookie of the browser, for example in base64url with
   `site.set_cookie` ([Cookies](http-binding.md#cookies)). Send the browser to the address with a `303 See Other`.

The transaction ends after `LOGIN_LIFETIME` (10 minutes). The address asks for the scope `openid`, the code challenge
`S256`, and the `response_mode` and the `max_age` that you chose.

## Handle the callback

At the redirect URI of each issuer, read the binding from the cookie with `Binding::from_bytes(bytes)`, and call
`rp.callback(store, redirect_uri, callback, &binding, now)`:

- `redirect_uri` is the redirect URI of the route, from your configuration, never from the request.
- `callback` is `Callback::Query(query)` for the query of a `GET` with no `?`, or `Callback::Form(body)` for the
  form body of a `POST`.

The engine checks, in order: the `state` is the state of the binding; the transaction of the state is open; the redirect
URI and the response mode are the ones of its issuer; the `iss` names that issuer; and the response holds no `error`
and one `code`. It gives an `Exchange`.

## Send the token request

`exchange.request()` gives the `TokenRequest`. Send a `POST` to `request.url()`, with `Content-Type:
application/x-www-form-urlencoded`, `Accept: application/json`, `Authorization: request.authorization()` when it is
`Some`, and the body `request.body()`. The body and the field hold the code, the PKCE verifier, and the client secret:
never log them.

Give the result to `exchange.finish(&rp, fetched, now)`:

- `Ok(Fetched { status, body })` only after the complete body arrived, each framing and checksum check passed, each
  content coding was decoded within your bounds, and within the deadline of the fetch.
- `Err(FetchError::Deadline)`, `Err(FetchError::Truncated)`, `Err(FetchError::TooLarge)`, or
  `Err(FetchError::Transport)` for each other end. A failed fetch gives no evidence, also when a part of the body
  arrived.

## Finish and commit the sign-in

`exchange.finish` verifies the ID token with the current keys and algorithm list of the issuer before it uses a
claim, and gives a `SignIn`:

- The signature, under the profile of its algorithm in the list of the issuer, and the issuer, the audience, `exp`,
  and `nbf` ([Verify and sign JOSE tokens](jose.md)).
- `azp`: for more than one audience, it must be there, and it must be the client ID.
- `iat`: not more than `CLOCK_SKEW_MAX` (60 seconds) before the start of the transaction, or after the reading.
- `nonce`: the nonce of the transaction.
- `sub`: 1 to 255 bytes of ASCII.
- `auth_time`: when the start set `max_age`, it must be there and no older than `max_age` plus `CLOCK_SKEW_MAX`.

`sign_in.evidence()` gives the `Federated` evidence: `issuer`, `subject`, `auth_time`, `acr`, `amr`, and `time`, the
reading of the verification. A provider identity is the pair of the issuer and the subject. The `acr` and the `amr` are
statements of the provider: the evidence derives no strength and no phishing resistance from them. No other claim, such
as an email address, enters the evidence.

Give the `SignIn` to the site: `site_rp.provider_sign_in` for a sign-in or a sign-up, and `site_rp.link` for a link
([Link provider identities to accounts](account-linking.md)). Each commit reads the transaction at the version of the
callback, ends it, and takes the end of the transaction as its deadline. After the commit, the same callback refuses
with `Error::Transaction`. The engine keeps no provider token.

## Outcomes

Each `oidc::Error` implements `transition::Recover`, so `?` gives a `rsauthnz_http::Problem`. Each refusal of a
response or a transaction has the recovery `Restart`: nothing committed, and the human starts again.

| Error | Cause |
| --- | --- |
| `Error::Config` | A value of the configuration is not of its form, or two issuers share an identifier or a redirect URI |
| `Error::Keys` | The key set refuses, or gives no key for an algorithm of the list |
| `Error::Issuer` | The relying party has no such issuer |
| `Error::Name` | The display name of a sign-up is empty, longer than `NAME_BYTES_MAX` (256 bytes), or fails the text check |
| `Error::Malformed` | The parameters of the callback are not form encoding within `CALLBACK_BYTES_MAX` (4,096 bytes), repeat a parameter, or have no code |
| `Error::State` | The `state` is missing, or is not the state of the binding: the response is for another browser |
| `Error::Transaction` | No open transaction has the state: it is unknown, or a sign-in consumed it |
| `Error::Expired` | The end of the transaction passed |
| `Error::RedirectUri` | The response came to the redirect URI of another issuer |
| `Error::ResponseMode` | The response came in another response mode than the mode of its issuer |
| `Error::Mixup` | The `iss` is missing while the issuer advertises it, or names another issuer |
| `Error::Provider` | The provider answered with an error, such as `access_denied` |
| `Error::Fetch` | The fetch of the token response, a discovery document, or a key set failed |
| `Error::Document` | A fetched discovery document or key set has another status than `200`, or the discovery document is not a JSON object within `DISCOVERY_BYTES_MAX` (64 KiB), lacks an endpoint, has an address that is not `https://`, or names no algorithm of your list. The installed document stays |
| `Error::Discovered` | The discovery document names another issuer than the configured one. The installed document stays |
| `Error::Trust` | The discovery document or the key set is missing, stale, or refused: the `trust::Error` gives the cause, such as `Missing`, `Stale`, `KeySet`, or `Ticket` |
| `Error::UnknownKey` | No key of the fetched key set verifies the ID token. Refresh the key set with `rp.unknown_key` and finish again |
| `Error::Token` | The token response is not `200`, or is not a JSON object within `TOKEN_RESPONSE_BYTES_MAX` (32 KiB) with an `id_token` and a `token_type` of `Bearer` |
| `Error::IdToken` | The ID token refuses: the `jose::Error` gives the cause, such as `Algorithm`, `Signature`, `Issuer`, `Audience`, or `Expired` |
| `Error::AuthorizedParty` | More than one audience and no `azp`, or an `azp` that is not the client ID |
| `Error::Nonce` | The `nonce` is missing, or is not the nonce of the transaction |
| `Error::IssuedAt` | The `iat` is outside the transaction |
| `Error::AuthTime` | The start asked for a maximum age, and the `auth_time` is missing or older |
| `Error::Claims` | A claim is missing, has another type, or passes its bound, such as more than `AMR_MAX` (8) `amr` values |
| `Error::Record` | A transaction record is not valid, or names an issuer that the relying party no longer has, also at the finish |
| `Error::Time` | The reading has no bound, or a time overflows |
| `Error::Transition` | The proposal of the start refuses |

## Limits

- A start is one commit, from a browser that is not signed in. Limit the rate of starts of one client with the
  admission of your host ([Admit rsauthnz work](admission.md)).
- A callback is one HMAC-SHA256 tag and one keyed read. A finish is one signature check, after the cheap checks of the
  header: a profile of another algorithm refuses before signature work.
- The secret of the binding, the `state`, the `nonce`, the PKCE verifier, the code, and the client secret never enter
  `Debug`, an error, or a log of the engine.
- A discovery document has at most `DISCOVERY_BYTES_MAX` (64 KiB), and a key set the bounds of
  `jose::Profile::with_key_set`. Each issuer has at most one fetch of each document in flight, and at most one key set
  fetch for unknown keys in each `retry`.
- OpenID Federation trust chains, PAR, `private_key_jwt`, DPoP, the native and device flows, and logout are not part
  of this engine yet.

## Support

The engine runs in the tests on this Mac (macOS aarch64), on the memory binding, against two in-test providers with
Ed25519 keys: one that answers in the query and advertises `iss`, and one that answers with form_post and does not. They
cover the authorization request and PKCE S256, `client_secret_basic` and `client_secret_post`, the evidence of a valid
ID token, a mix-up, each refused claim, an algorithm outside the list, an expired transaction, a failed
fetch, another browser and response mode, and the `Debug` output. With discovery, they cover a document of another
issuer, an algorithm that discovery does not name, a failed or invalid refresh of each document, a key outside the
set, a key rotation, a flood of unknown keys, and a token that names a key URL. The commits of the site, with the consumption of the
transaction, have their own tests ([Link provider identities to accounts](account-linking.md#support)). No real
provider has run it yet.

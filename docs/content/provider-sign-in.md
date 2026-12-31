# Sign in with an identity provider

A person signs in with an OpenID Connect provider, such as Google or Keycloak, or with GitHub.
`Auth` runs the authorization code flow with S256 PKCE, verifies the response, and commits the sign-in.
Your server gives one function that sends HTTPS requests.

To use an API of the provider, see [Call a provider API](provider-api.md).
To try a sign-in with a local Keycloak, run the [web example](web-example.md#sign-in-with-keycloak).

## The short path

1. Register the callback `https://app.example/provider/callback/{name}` at the provider. Use another `{name}` for each issuer.
   A name has ASCII letters, digits, hyphens, and underscores.
2. Choose a [profile](#choose-a-profile). Give it to the builder with the custody of the client keys and your
   [HTTPS function](#send-the-requests):

   ```rust
   use core::time::Duration;

   use rsauthnz::crypto::Algorithm;
   use rsauthnz::custody::{Custody, KeyId};
   use rsauthnz::oidc::{Config, Security};
   use rsauthnz::trust::Freshness;

   // The custody opens each key, or makes it at the first run.
   let client_key = keys.key(KeyId::from_bytes(*b"oidc-client-key1"), Algorithm::Es256, &mut random).await?;
   let dpop_key = keys.key(KeyId::from_bytes(*b"oidc-dpop-key-01"), Algorithm::Es256, &mut random).await?;
   // Register this JWK set at the provider, or serve it at the `jwks_uri` of the client.
   let registration = rsauthnz::jose::key_set(&[&client_key])?;
   let freshness = Freshness::within(Duration::from_secs(3605), Duration::from_secs(5));
   let work = Config::discovery(
       "https://accounts.example",
       "app",
       "https://app.example/provider/callback/work",
       Security::fapi2(&client_key, &dpop_key),
       &[Algorithm::Es256],
       freshness,
   );
   let auth = Auth::builder("https://app.example", "Example")
       .identity_providers(&[work], keys, |request| Box::pin(send(request)))?
       .build(store, &custody, clock)
       .await?;
   ```

3. Mount the [route set](http-binding.md#the-route-set).
   Keep query strings, request bodies, cookies, and provider credentials out of each log, also of a proxy.
4. Name the provider to the [components](components.md#set-the-access-and-the-words). The sign-in and the account then show a button
   for each action:

   ```js
   configure({ providers: { "https://accounts.example": "Work" } });
   ```

   On a page of your own, call the [browser adapter](browser-adapter.md#identity-providers) from one button for each action.

The provider sends the browser to the callback. The callback finishes the sign-in, and opens the page that started it.
If the callback page cannot confirm the result, call `session()` or `providerLinks()` before a new start. Never send a
code again.

A sign-in ends after ten minutes. A new start replaces the open one in all tabs of the browser.

## Send the requests

With [`Fetch`](https-client.md), the function is `move |request| Box::pin(fetch.provider(request))`. With another HTTP client, your
function takes a `rsauthnz::auth::ProviderRequest` and returns `Result<rsauthnz::auth::ProviderReply, rsauthnz::oidc::FetchError>`:

- Check TLS, and check the destination against your egress policy.
- Set a deadline and a byte limit that include the decoding of the body.
- Send no cookies, follow no redirect, and never repeat a request.
- Prefer a TLS client that offers a hybrid post-quantum key exchange, such as X25519MLKEM768.

| Request | Action |
| --- | --- |
| `Get(url)` | Get `url`: a discovery document, a federation statement, or a key set |
| `Post(request)` | Check [`request.tls_identity()`](#use-mutual-tls). Post `request.body()` to `request.url()` as `application/x-www-form-urlencoded`, with `Accept: application/json`. Set `Authorization` and `DPoP` when `request` gives them |
| `UserInfo(request)` | Get `request.url()` with the `Authorization` of `request.authorization()`, `Accept: application/json`, and a `User-Agent` that names your application |
| `Api(call, request)` | Send the [call of an agent](provider-api.md#let-an-agent-call-the-api) |

Return `ProviderReply::new(status, body, nonce)` for each complete response, also for a refusal of the provider. `nonce`
is the value of its `DPoP-Nonce` field, or `None`. Return a `FetchError` for a partial, late, or oversized response.

After a failed `Get`, the documents of the last one serve until the end of their
[freshness](trust-snapshots.md#choose-the-times). Then each request that needs them refuses, until a fetch works.

## Choose a profile

| Provider | `rsauthnz::oidc::Config` | Notes |
| --- | --- | --- |
| OpenID Connect with discovery, such as Keycloak, Okta, and Auth0 | `discovery` | Set the [client protections](#choose-the-client-protections) |
| Google | `google` | |
| Microsoft Entra | `entra` | One callback for each tenant, with the issuer `https://login.microsoftonline.com/<tenant-guid>/v2.0` |
| Sign in with Apple | `apple` | The client ID is the Services ID. The custody holds the ES256 key of the registration |
| GitHub | `github` | The subject is the numeric ID of the user |
| A native application or a CLI | [`native`](#sign-in-from-a-native-application) | A public client |
| A federation | [`Metadata::Federation`](#use-federation-trust) | No registration at the provider |

The Google, Entra, Apple, and GitHub profiles use a client secret and PKCE, with the other protections off. Keep the
secret on the server.

The callback is a `GET` with a query, but Apple sends a form. For a form from another provider, set
`config.response_mode = ResponseMode::FormPost`.

For another OAuth provider, use `Metadata::UserInfo`. The provider must accept S256 and give a stable positive integer `id` for the
owner of the token. The [`github` constructor](../../src/oidc/profiles.rs) shows each value.

### Fresh verification

A sensitive change needs a [fresh user verification](accounts.md#fresh-user-verification).
`Config::discovery` and `Config::native` ask the provider for one with each redirect: an authentication at most 300 seconds
old, with a signed `auth_time`. For another OpenID Connect provider that gives `auth_time`, set
`config.verification = Verification::Recent`.

The Google, Entra, Apple, and GitHub profiles do not ask for one. Those sign-ins permit only
[the first passkey](accounts.md#add-the-first-passkey) of an account, for 5 minutes. The passkey then permits the rest, such as the
approval of an agent and the erasure of the account.

### Check the UserInfo subject

OpenID Connect sign-in needs no UserInfo request. If your provider requires one, register its endpoint after
`identity_providers`:

```rust
let builder = builder.provider_user_info(issuer, "https://id.example/userinfo", &["profile"])?;
```

The sign-in then refuses unless the endpoint gives the `sub` of the verified ID token.
This check needs a confidential client with bearer tokens, so it excludes DPoP, mutual TLS, FedCM, and an API registration.

## Link identities to accounts

- The issuer and the subject name a provider identity. An email address, a name, or a group never links, finds, or
  recovers an account.
- An identity links to one account, and an account has at most 16 links.
- A sign-in with an identity that has no link refuses with the type [`no-account`](problems.md#no-account). The page of the
  callback tells the person to make an account.
- A sign-up with a linked identity signs in to its account.
- A link and an unlink need a fresh user verification. An unlink ends no [session](sessions.md#end-a-session).
- A link is a sign-in method, as a passkey is. An account keeps at least one of them, and a recovery code does not count.
- A [recovery](recovery.md) through the route set and an [erasure](accounts.md#erase-an-account) end each link. The
  identity can then link again.

For routes of your own, use `Auth::provider_start`, `Auth::provider_finish`, `Auth::provider_links`, and
`Auth::unlink_provider`.

## Choose the client protections

`Security::fapi2(&client_key, &dpop_key)` turns on the protections of the
[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html): PAR, `private_key_jwt`, and DPoP.
Turn one off only for a provider that lacks it:

```rust
let security = Security { par: Par::Off, ..Security::fapi2(&client_key, &dpop_key) };
```

| Protection | Value | It stops | The metadata of the provider |
| --- | --- | --- | --- |
| [Pushed request](https://www.rfc-editor.org/rfc/rfc9126) (PAR) | `Par::Pushed` | A change of the request in the browser | `pushed_authorization_request_endpoint` |
| [`private_key_jwt`](https://www.rfc-editor.org/rfc/rfc7523) | `ClientAuth::PrivateKeyJwt` | The theft of a client secret | `token_endpoint_auth_methods_supported`, and `token_endpoint_auth_signing_alg_values_supported` if present |
| [DPoP](https://www.rfc-editor.org/rfc/rfc9449) | `TokenBinding::Dpop` | The use of a stolen code or token | `dpop_signing_alg_values_supported` |
| [Mutual TLS](#use-mutual-tls) client | `ClientAuth::TlsClient` | The theft of a client secret | `token_endpoint_auth_methods_supported` |
| [Certificate-bound token](#use-mutual-tls) | `TokenBinding::Certificate` | The use of a stolen token | `tls_client_certificate_bound_access_tokens` |
| [Signed request](https://www.rfc-editor.org/rfc/rfc9101) (JAR) | `Jar::Signed` | A request that no one can attribute to the client | `request_object_signing_alg_values_supported`, and `request_parameter_supported` without PAR |
| [Signed response](https://openid.net/specs/oauth-v2-jarm-final.html) (JARM) | `Jarm::Signed` | A change of the response in the browser | `response_modes_supported` and `authorization_signing_alg_values_supported` |

The engine never falls back. `Error::Unsupported(protection)` means that the metadata lacks a protection that is on.
`Error::Protection(protection)` means that the provider advertised it and then failed it.

The client and DPoP keys are of ES256, Ed25519, or ML-DSA-65. Use ML-DSA-65 where the provider takes it. FAPI 2.0 does not
list it, and its DPoP proof is about 7.3 KB, so check the header limit of the provider.
To rotate the client key, register the current key and the next one with `jose::key_set`.

### Use mutual TLS

Your TLS client must sign with `Custody::sign` and report the certificate that it presented.

1. [Issue a certificate](certificates.md#issue-a-certificate) with `Usage::Identity` and `Purpose::Client`.
   Make `TlsIdentity::new(&handle, leaf_der)?` from its accepted leaf and its custody handle.
2. For client authentication, set `ClientAuth::TlsClient(method, &identity)`:
   - `TlsMethod::Pki`: register the subject or an alternative name, for `tls_client_auth`.
   - `TlsMethod::SelfSigned`: register `identity.key_set()?`, for `self_signed_tls_client_auth`.
3. For certificate-bound tokens, set `TokenBinding::Certificate(&identity)`, and register
   `tls_client_certificate_bound_access_tokens: true`. Use one identity for both.
4. In your HTTPS function, present `identity.certificate()` when `request.tls_identity()` gives an identity, and sign with
   `identity.key()`. Keep the connections of each identity apart.
5. Take the leaf from the finished handshake, never from the request. Return `reply.with_certificate(Presented::new(leaf_der)?)`.
   If you cannot confirm the leaf, send nothing and return `FetchError::TlsIdentity`.

A new certificate needs a new consent for each API grant, also with the same key.

## Sign out with a provider

`signOut()` ends the session at your site. `providerSignOut()` also asks the provider to end its session. Offer it as a
separate button.

### Send the person to the provider

1. Check that the provider advertises an `end_session_endpoint`.
2. Register the return address `https://app.example/provider/logged-out`.
3. Permit the provider in the `form-action` policy of your page. Permit session storage.
4. Call `providerSignOut()` from the button.

The site ends its session first. Then the browser posts the ID token of that session to the provider.
If the provider or the session does not support this, the call refuses: offer `signOut()`. After a lost response, call `session()`.

### Accept a signed logout

1. Check that the provider advertises `backchannel_logout_supported`.
2. Register `https://app.example/provider/backchannel-logout`. One address serves each provider.
3. Let the provider reach this route without a cookie, with a form of up to 16,397 bytes.

A valid logout token ends the sessions of its `sid`, or of its `sub` when it has no `sid`. HTTP 200 means complete, and HTTP 400
means refused or incomplete. The provider can send the same token again until it expires, and the work continues.
A token with a lifetime over five minutes refuses.

The memory binding can refuse a valid logout during the first minute after a start, because each start raises its
[replay floor](restore.md).

## Sign in from a native application

A native application uses the system browser and a public client. It holds no secret. Use the Rust API, not the routes.

1. Bind a port on `127.0.0.1` or `[::1]`. Register a loopback callback, such as `http://127.0.0.1:55001/oidc/a`.
   For an HTTPS callback, make sure that the operating system gives it to your application.
2. Give `Config::native(issuer, client_id, redirect, algorithms, freshness)` to `identity_providers`.
3. Call `auth.provider_start(issuer, ProviderAction::SignIn).await?`. For a sign-up, use `ProviderAction::SignUp(&name)`.
4. Open `start.address` in the system browser, never in an embedded one. Keep `start.binding` in memory.
5. Check the host, the port, the path, and the method of the callback. Then give its query, without the `?`:
   `auth.provider_finish(redirect, Callback::Query(query), &start.binding, None, client).await?`.
6. Close the listener after the result, a cancellation, or ten minutes.

`Some(opened)` gives the session. After a lost reply, start again.

## Sign in without a browser on the device

The person approves the sign-in on another device ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html)).
The [native CLI example](native-cli-example.md#sign-in-with-keycloak) shows this flow.
Use `Config::native`. The provider must advertise the device grant and put the nonce in a signed ID token.

1. Call `auth.device_start(issuer, ProviderAction::SignIn).await?`.
2. Show `device.verification_uri()` and `device.user_code()` apart. Never log them or put them in a URL.
3. Wait until `device.next_poll()`. Stop at `device.deadline()`.
4. Call `auth.device_poll(&mut device, client).await` once. For `Ok(None)`, go to step 3. `Ok(Some(opened))` gives the session.
5. Stop at an error. Start again only when the person asks.

The provider limits the guesses of a user code, so check its limit first. A device sign-in permits no sensitive change, and no
first passkey.

## Sign in with FedCM

FedCM lets a person choose a linked identity in the browser. It is off by default. It works in Chromium, and no live
provider has run it.

1. Use `ClientAuth::Basic` or `ClientAuth::Post`, with each other protection off.
2. Call `.fedcm("https://b.example", "https://b.example/fedcm.json")?` after `identity_providers`.
3. Call `providerSignIn(issuer)`. Where FedCM is not available, it uses the redirect.

The provider must put the nonce and `auth_time` in the ID token. FedCM gives no protection of the code flow, so keep the
redirect for an issuer that needs one. A sign-up and a link always use the redirect.

## Use federation trust

[OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0-final.html) replaces the registration at each provider.
Your site signs a statement of its keys and addresses, and the federation vouches for the site.

1. Get the ID and the key set of each trust anchor through a trusted channel. Each key needs a distinct `kid`.
2. Configure each provider. The client ID is the origin of your site:

   ```rust
   let anchor = TrustAnchor { id: "https://anchor.example", key_set: anchor_keys };
   let federation = Federation { freshness, anchors: &[anchor], intermediates: &[], algorithms: &[Algorithm::Es256] };
   let work = Config {
       metadata: Metadata::Federation(federation),
       ..Config::discovery(
           "https://accounts.example",
           "https://app.example",
           "https://app.example/provider/callback/work",
           Security::fapi2(&client_key, &dpop_key),
           &[Algorithm::Es256],
           freshness,
       )
   };
   ```

3. Register the site with a key that signs nothing else:

   ```rust
   let entity = Entity {
       keys: vec![federation_key],
       superiors: vec!["https://anchor.example".into()],
       client_keys: Vec::new(),
   };
   let builder = builder.identity_providers(&[work], keys, |request| Box::pin(send(request)))?.federation_entity(entity)?;
   ```

4. Give `https://app.example` and `jose::key_set(&[&federation_key])?` to the operator of each superior.

The route set serves the statement at `/.well-known/openid-federation`, and signs the next one after 12 hours. Its
[`Entity`](../../src/oidc/federation/entity.rs) explains a key rotation.

You name at most eight anchors and intermediates, and a path has at most two intermediates. One search sends at most 16 requests.
Only these authorities can give a fetch address, but apply your egress policy to each one.
The provider must support `automatic` registration. An embedded trust chain, an unknown critical extension, and an unknown policy
operator refuse. The library evaluates no trust mark.

The metadata ends at the earliest `exp`, or at `iat` plus `max_age`, of its statements. Choose `max_age` for the issue
schedule of the federation, because a fetch does not renew an old signature.

## Drive the engine yourself

`Auth` drives `rsauthnz::oidc`, which does no I/O. Use the engine directly only when `Auth` does not fit your server.
Its [module documentation](../../src/oidc/mod.rs) gives the steps, a tested example, and each error with its recovery.

- The commit of the start gives a 32-byte binding for a `__Host-` cookie. The store holds no secret.
- A callback refuses in another browser, at the redirect URI of another issuer, and with the `iss` of another issuer.
- One exchange gives one token request. After a lost response, start again: a second request can spend the code twice.
- `Error::UnknownKey` means that the provider rotated its keys. Refresh the key set once and finish again.
- `Error::DpopNonce` asks for one more request with the nonce of the answer.

## Tested providers

Test your registration with the live provider before you deploy. These have run:

- The [OpenID Foundation suite v5.3.5](https://gitlab.com/openid/conformance-suite/-/tags/release-v5.3.5), on 2026-12-26.
  Each required test passed in these plans. The [records](../../tests/oidc/records) give each verdict. They are no
  certification.
  - OpenID Connect: Basic, Config, Form Post Basic, RP-initiated logout, and back-channel logout.
  - FAPI 2.0: Security Profile and Message Signing.
  - OpenID Federation: the deployed entity, and the sign-in with PAR and with the signed request in the address. The
    sign-in ran on the suite with two corrections. The original expects the ID of the client as the audience of the client
    assertion, and its token response has no `access_token` and no `token_type`.
- [simplesamlphp-module-oidc](https://github.com/simplesamlphp/simplesamlphp-module-oidc) 6.6.2 in a federation of
  [lighthouse](https://github.com/go-oidfed/lighthouse) 0.24.1, on Linux: web sign-up and sign-in through a trust anchor and
  an intermediate. Deploy the module at 6.7.1 or later, which corrects a
  [security defect](https://github.com/simplesamlphp/simplesamlphp-module-oidc/security/advisories/GHSA-4c8x-2cx6-6hrj).
- Keycloak 26.8.2 on Linux: web sign-up with a query and a form, native sign-up, and device sign-in.

Google, Entra, Apple, GitHub, and FedCM ran only with controlled replies.

The [conformance tests](../../tests/oidc/foundation.rs) need a disposable Linux host with Python 3, OpenSSL, and Docker:

```sh
cargo xtask test -p rsauthnz --test oidc --run-ignored only -E 'test(foundation::)' --no-capture
```

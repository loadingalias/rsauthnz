# Sign in with an identity provider

A person signs in with OpenID Connect or an OAuth provider that identifies the access token owner.
The relying party in `rsauthnz::oidc` verifies the provider response and records the issuer, subject and source of the evidence.
Your host sends each request with a deadline and returns a complete response or a typed failure.

The engine verifies the provider. The site commits the sign-in, the sign-up, or the link, which consumes the
transaction ([Link provider identities to accounts](account-linking.md)).

Examples with a local Keycloak: the [web journey](web-example.md#sign-in-with-keycloak) and the
[device sign-in of a CLI](native-cli-example.md#sign-in-with-keycloak).

For a CLI, use [native sign-in](#sign-in-from-a-native-application) or [device sign-in](#sign-in-without-a-browser-on-the-device).

## The short path

Use [Sign in with a provider](quickstart.md#sign-in-with-a-provider) to add a provider to an existing site.
`Auth` handles discovery or [federation trust](#use-federation-trust), pushed authorization requests, one DPoP nonce challenge and the account commit.
If the ID token names an unknown key, `Auth` can refresh the keys once and check the same response again.

1. Register a different HTTPS address on the site for each issuer. Use `/provider/callback/{name}`.
   Use one or more ASCII letters, digits, hyphens or underscores for `name`.
   `Config::discovery` selects a query response. For `form_post`, set `config.response_mode = ResponseMode::FormPost`.
2. Give `Auth::builder(…).identity_providers` the configurations, key custody and one HTTPS function.
   Use the [client keys and freshness bounds](#configure-the-issuers) of the site.
3. Mount the [route set](http-binding.md#the-route-set) and enable JavaScript.
   Keep query strings, request bodies, cookies and provider credentials out of logs, including proxy logs.

The host function takes `rsauthnz::auth::ProviderRequest<'_>` and returns a future that implements `Send`.
Its result is `Result<rsauthnz::auth::ProviderReply, rsauthnz::oidc::FetchError>`.
Check TLS and the destination against the egress policy. Set a deadline and a byte limit that include body decoding.
Send no cookies. Follow no redirect. Never repeat a request automatically.

| Request | Host action |
| --- | --- |
| `ProviderRequest::Get(url)` | Get the discovery document, federation statement or key set at `url`. |
| `ProviderRequest::Post(request)` | Ask for JSON with `Accept: application/json`. Check [`request.tls_identity()`](#use-mutual-tls) first. Post `request.body()` to `request.url()` as `application/x-www-form-urlencoded`. Set `Authorization` and `DPoP` only when `request.authorization()` and `request.dpop()` give them. |
| `ProviderRequest::UserInfo(request)` | Send one HTTPS GET to `request.url()`. Set `Authorization` to the bytes of `request.authorization()`. Ask for JSON and send a `User-Agent` that identifies the application. |
| `ProviderRequest::Api(call, request)` | Send the [call of an agent](#let-an-agent-call-a-provider-api). Check [`request.tls_identity()`](#use-mutual-tls) first. Send `call.method` to `call.url` with each field of `call.fields` and the body `call.body`. Set `Authorization` to `request.authorization(presented)`, and `DPoP` when `request.dpop()` gives it. Add each field that the API needs, such as its version. Refuse an answer over `oidc::API_BYTES_MAX` (1 MiB). Give the fields of the answer with `reply.with_fields(fields)`, each name in lowercase. |

Return `ProviderReply::new(status, body, nonce)` for a complete response, including a provider refusal.
Give the decoded body as bytes. Give the single `DPoP-Nonce` field as a string, or `None` when absent.
For mutual TLS, add the handshake result with `reply.with_certificate(presented)`.
Return `FetchError` for a transport failure, timeout, truncated body or size violation.

The start sets the HTTP-only `__Host-provider` cookie for ten minutes. A new start replaces it in all tabs.
The callback page accepts a query or a form of at most 16 KiB, in the configured mode.
A form needs the exact origin of the authorization endpoint. The page makes no account change.
Its script removes the query from browser history and calls `fetch` once from the site origin.
This request carries the binding cookie with either `SameSite=Lax` or `SameSite=Strict`.
The transport can deliver a POST twice. After a commit, the route refuses the same transaction before another token request.

On a successful reply, the browser returns to `/`. A sign-in or sign-up opens a session. A link keeps the current session.
Link and unlink require fresh user verification. The last sign-in method stays.
If the page cannot confirm the result, return to the site and check `session()` or `providerLinks()` before starting again.
Never send the code again.

## Choose a web profile

Use one `rsauthnz::oidc::Config` per registered callback. Supply the [freshness limits](#configure-the-issuers) for discovery.
Keep the client secret on the server. Check the [test coverage](#support) before deployment.

| Registration | Constructor | What the profile checks |
| --- | --- | --- |
| Generic OpenID Connect, including Keycloak, Okta and Auth0 | `Config::discovery(issuer, client_id, redirect_uri, security, algorithms, freshness)` | Exact issuer, configured algorithms and [client protections](#choose-the-client-protections) |
| [Google](https://developers.google.com/identity/openid-connect/openid-connect) | `Config::google(client_id, redirect_uri, secret, freshness)` | `https://accounts.google.com`, query callback and RS256 ID token |
| [Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens) | `Config::entra(issuer, client_id, redirect_uri, secret, freshness)` | Tenant issuer, signing key scope, signed tenant ID (`tid`), query callback and RS256 ID token |
| [Sign in with Apple](https://developer.apple.com/documentation/signinwithapple/configuring-your-environment-for-sign-in-with-apple) | `Config::apple(services_id, redirect_uri, team_id, key_id, &key, freshness)` | `https://appleid.apple.com`, form POST callback and RS256 ID token |
| [GitHub OAuth app](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps) | `Config::github(client_id, redirect_uri, secret)` | Query callback and the numeric ID from the [authenticated user request](#get-the-oauth-user) |

Each named web profile uses an authorization code, `state`, S256 PKCE and client authentication in the POST body.
These profiles turn off PAR, DPoP, mutual TLS, JAR and JARM. Each OpenID Connect profile also checks a signed nonce.
The GitHub profile requests scopes only for [API access](#connect-github). Never use an email address or login name as the subject.

For Entra, register a separate callback for each allowed tenant.
Use `https://login.microsoftonline.com/<tenant-guid>/v2.0` as the issuer. Replace `<tenant-guid>` with the tenant ID.
Shared discovery at `common/v2.0` must give the template `https://login.microsoftonline.com/{tenantid}/v2.0`.
A signing key must name the template or the exact issuer. The signed issuer and `tid` must match the registration.
A token cannot select a tenant or a fetch address.

For Apple, supply the custody handle of the registered ES256 key and its Apple key ID.
A new, unrelated key cannot sign for that registration.
`ClientAuth::SignedPost` sends a JWT as `client_secret`. Custody signs it for the provider issuer.
The JWT names the team as issuer and the Services ID as subject. It expires after 60 seconds.

### Select the verification requirement

`Config::discovery` and `Config::native` use `Verification::Recent`.
For redirects, `Auth` requests a maximum age of 300 seconds and checks the signed `auth_time`.
Google, Entra, Apple and GitHub constructors select `Verification::SignIn`.
A sign-in with this setting gives no fresh verification, even if the token includes `auth_time`.
For an OpenID provider that supports the requirement, set `config.verification = Verification::Recent`.
GitHub refuses that setting. Linking still needs a current session with fresh verification.

For existing `Config` literals, add `verification: rsauthnz::oidc::Verification::Recent` to keep the previous behavior.
Handle `ProviderRequest::UserInfo` in the [host function](#the-short-path).
Check `Federated::assertion` before you use a claim that needs an ID token.
To add another provider, see [Extend provider sign-in](provider-extensions.md).

### Check the OpenID Connect UserInfo subject

By default, an OpenID Connect sign-in needs no UserInfo request.
Use this option for a confidential web client with bearer tokens.
The same issuer cannot use FedCM, DPoP, mutual TLS or a provider API registration.

1. After `identity_providers`, register the trusted HTTPS endpoint and the scopes that the provider requires.
   Give up to 32 distinct scopes of 1 to 64 OAuth scope characters each. The client adds `openid`.

   ```rust
   let builder = builder.provider_user_info(issuer, "https://id.example/userinfo", &["profile"])?;
   ```

2. Handle `ProviderRequest::UserInfo` in the [host function](#the-short-path).
   Send the bearer token only to the registered endpoint. Limit the decoded JSON reply to 16 KiB.

The client verifies the ID token before one GET.
It requires HTTP 200 and a single string `sub` equal to the subject in the ID token.
A failed check prevents sign-in, sign-up and linking. Start again with a new code after a refusal.
The ID token remains the identity evidence. The site keeps no access token or refresh token for this check.
See [OpenID Connect Core, UserInfo response](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse).

## Sign out with a provider

Use `signOut()` for local sign-out. Offer `providerSignOut()` as a separate action.
It ends this session and asks the provider to end its session.
Both logout features work without provider API consent. Discovery or federation enables each feature in the resolved metadata.
Front-channel logout has no route.

### Send the person to the provider

1. Check that the provider advertises an HTTPS `end_session_endpoint`.
2. Register the site origin and `/provider/logged-out` as the return address, for example `https://app.example/provider/logged-out`.
3. Permit a form POST to the provider endpoint in the page's `form-action` policy. Allow session storage in the tab.
4. Call `providerSignOut()` from `/rsauthnz.js` on the sign-out button.

The site checks the browser origin and session. Only a committed local revocation releases the ID token of that session.
The browser sends `id_token_hint`, `client_id`, `post_logout_redirect_uri` and a fresh `state` in a form POST.
Keep the response and form bodies out of logs. Never put the hint in a URL.
The return page compares the state with the value in this tab, removes it on success and returns to `/`.
A return gives no authority. See [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html).

Without a usable hint or endpoint, offer local sign-out. After a lost response, check `session()` before another action.
The provider session can remain active after local sign-out. A sign-out does not unlink the identity or revoke an API grant.

For a custom adapter, call `auth.provider_sign_out(&access).await` after the same browser checks.
Use `LogoutRequest::endpoint` as the form action and `id_token_hint()` only in the body.
Use the sessions from `auth.sessions()`. A separate `Sessions::new` has no site key to seal a hint.

### Accept a signed logout

1. Check that the provider advertises `backchannel_logout_supported`.
2. Register `/provider/backchannel-logout/{name}` at the site origin. Use the same name as the issuer's callback.
3. Accept a provider POST with `Content-Type: application/x-www-form-urlencoded` and one `logout_token`.
   Limit the body to `oidc::LOGOUT_BYTES_MAX` (16,397 bytes). The route needs no browser cookie.

The route selects the issuer. The site checks its signature, issuer, audience, time, `jti` and
[back-channel logout event](https://openid.net/specs/openid-connect-backchannel-1_0.html).
A `nonce` refuses. The interval from `iat` to `exp` must be positive and at most five minutes.
The token must still be valid at each commit. The site allows up to 60 seconds of issuer clock skew.
For a new logout, `iat` less the skew must be later than the [replay floor](restore.md).
The memory store sets this floor on every start. It can refuse a valid logout during the first minute after startup.

A `sid` selects only sessions of that provider session ID. A supplied `sub` must agree.
Only a token without `sid` can select all sessions of its `sub`. Both lookups stay within one issuer and client.
Each commit revokes at most 15 local sessions. One delivery can commit up to 16 pages.
The last commit consumes `jti` until expiry, even when no session matches.

The response has an empty body. HTTP 200 means completion. HTTP 400 means refusal or incomplete work.
After interruption, the provider can deliver the same signed token until expiry. Completed pages stay revoked.
A different token with the same `jti` cannot resume the work. After expiry, request a new logout.
For a custom route, call `auth.backchannel_logout(issuer, body).await`. Never take the issuer from the token.

## Request provider API access

Use the code flow for an identity that already has a [link](account-linking.md).
Ordinary sign-in, sign-up, linking and FedCM save no new API tokens.
The site decides who can call each API operation. A provider grant gives no permission at this site.

1. After `identity_providers`, call `builder.provider_api(issuer, "https://api.example", &["invoices"])?`.
   Register one HTTPS origin per issuer. Omit the path, trailing slash and default port.
   Allow up to 32 distinct OAuth scopes of 1 to 64 bytes each. Omit `openid`.
   For access after the first token ends, also register the scope `offline_access` at a [GitHub OAuth app](#connect-github),
   [Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity-platform/scopes-oidc#the-offline_access-scope),
   [Okta](https://developer.okta.com/docs/guides/refresh-tokens/main/) and
   [Auth0](https://auth0.com/docs/secure/tokens/refresh-tokens/get-refresh-tokens). Google needs no scope for it.
   With no scope, the provider grants API access by the registration of the client.
   Select [DPoP](#choose-the-client-protections) or a [certificate binding](#use-mutual-tls) when the provider supports it.
2. Call `connectProvider(issuer)` of the [browser adapter](browser-adapter.md) from a button. The person gives the consent at the provider.
   The request asks for each registered scope. An OpenID Connect provider also gets `openid` and `prompt=consent`, and Google gets
   [`access_type=offline`](https://developers.google.com/identity/protocols/oauth2/web-server) for a refresh token.
   To ask for fewer scopes, start the sign-in in a site action that checks the request origin:
   `auth.provider_start(issuer, ProviderAction::Api(&["invoices"])).await?` with `rsauthnz::auth::ProviderAction`.
   Set the [binding cookie](#the-short-path) with `start.binding.encode()`, `Site::set_cookie`, `CookieName::new("provider")` and
   `oidc::LOGIN_LIFETIME`. Stop if the encoding fails. Then send the browser to `start.address`.
3. The callback route saves the tokens and opens a new session of the linked account. For a callback of your own, call
   `auth.provider_finish`. In a session of another account, the callback refuses and changes nothing.
   The provider must return an access token. A missing `expires_in` gives the token 300 seconds. A zero refuses.
   If it returns `scope`, the API scopes must match the request. The scopes `openid`, `profile`, `email` and
   `offline_access` do not count. Write each scope as the provider returns it, such as `User.Read` at Microsoft Entra.
4. Get `(access, account)` from `auth.session`. Select the exact issuer and subject from `auth.provider_links(&account).await?`.
   Check the site policy. Call `auth.provider_request(&access, &link, "GET", "https://api.example/invoices", None).await?`.
   The commit checks the session, account revision, link, grant version and token deadline.
   An expired access token takes [one refresh](#refresh-a-grant) first.
5. Check `request.tls_identity()` before you connect. For a certificate binding, present that identity on the API connection.
   Pass the [handshake result](#use-mutual-tls) to `request.authorization(presented)`. Pass `None` for a connection without a client certificate.
   Send the successful result as `Authorization`. When `request.dpop()` gives a proof, send it as `DPoP` in the same request.
   Use the exact method and URL immediately. Follow no redirects. Keep both headers out of logs and browser responses.
   The proof binds the key, method, URL without query, and access token hash
   ([RFC 9449 section 7](https://www.rfc-editor.org/rfc/rfc9449.html#section-7)).
   For a DPoP challenge, supply the trusted API nonce as the last argument when a new request is safe.

The sign-in commit replaces the grant for that link. It seals both tokens with XChaCha20-Poly1305 under a key derived from the site secret.
The seal binds the record key and version. Unlink and full recovery end local access.
They cannot retract a request that the site already sent to the provider.

### Connect GitHub

Add `X-GitHub-Api-Version` and a `User-Agent` to each [API request](#the-short-path) in the host function.
Register the [GitHub profile](#choose-a-web-profile) and its API:

- For an OAuth app, name the scopes:
  `provider_api("https://github.com", "https://api.github.com", &["repo", "offline_access"])`.
  With [`offline_access`](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps), the access token
  has 8 hours and the refresh token has 184 days. Without it, the connection ends after 300 seconds.
- For a GitHub App, give `&[]`. The permissions of the app limit the access. Keep the expiry of user tokens on.

Register no scope that another one includes, such as `read:user` with `user`. The reply of GitHub names only the wider scope,
so the consent refuses. A person who removes a scope at GitHub also gets no connection.

### Refresh a grant

The first request after the end of the access token refreshes the grant. Your code calls nothing for it.
A commit reserves the grant for 60 seconds before the host sends the refresh, so one refresh runs at a time.
Only that reservation can accept the reply, while the link remains current.
Success replaces the tokens together. If the provider omits a replacement refresh token, the original stays
([RFC 6749 section 6](https://www.rfc-editor.org/rfc/rfc6749.html#section-6)).

A request during these 60 seconds gives `Refreshing`. The API received nothing, so send the request again later.
A lost reply, an outage or an error such as `invalid_client` keeps the grant. After the 60 seconds, the next request starts
another refresh with the same refresh token. Keep the deadline of the host function under 60 seconds.

Only the provider ends a refresh token. After `invalid_grant`, or a reply with other scopes, the site ends the grant and gives `Consent`.
A provider that rotates its refresh tokens can have ended the token of a lost reply. It then refuses the next refresh, and
its log can report a second use of the token ([RFC 9700 section 4.14.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2)).
A grant with no refresh token ends with its access token. A [move without the site secret](export.md#keys-that-stay-behind)
ends each grant.

## Let an agent call a provider API

An agent calls the API of a provider with the connection of its owner. The site adds the token to each call.
The agent never receives it.

1. [Register the API and get the consent](#request-provider-api-access) of the person (steps 1 to 3).
   One person needs one identity with a grant at the issuer. With two, each call refuses.
2. Handle `ProviderRequest::Api` in the [host function](#the-short-path).
3. Let your [policy](authorization.md) permit the calls to the person. An agent never gets more than its owner holds.
   The action is the HTTP method and the resource is the issuer, in the namespace `rsauthnz.provider`
   (`rsauthnz::auth::PROVIDER`). The policy sees no path, so the scopes of the consent limit what a method can reach.
   Leave out a scope with which the API gives new credentials, because the agent reads each answer.
4. Issue a [grant](grants.md#issue-a-grant) with that permission. Each call costs 1 `rsauthnz.provider:call`:

   ```json
   {
     "resource": "rsauthnz.provider:https://b.example",
     "action": "rsauthnz.provider:GET",
     "budget": { "unit": "rsauthnz.provider:call", "limit": 100, "period": 3600 }
   }
   ```

5. The agent sends the call to `/provider/api/{name}/{path}?{query}` of the site, with the method of the call and
   [its signature](http-signatures.md). `{name}` is the name of the callback of the issuer.
   `GET /provider/api/b/invoices?page=2` calls `https://api.example/invoices?page=2`.

The host of a call comes only from the registration. The address has at most 2,048 bytes. A dot segment, `TRACE`, and
`CONNECT` refuse.
The provider receives the body, of at most 1 MiB, and these fields of the agent: `accept`, `content-type`,
`idempotency-key`, `if-match`, `if-none-match`, `prefer`, and `range`.
The agent receives the status, the body, and these fields: `content-range`, `content-type`, `etag`, `last-modified`,
`link`, `location`, `preference-applied`, `retry-after`, and each name that contains `ratelimit`.
The site follows no redirect. For the address of a `link` or a `location`, the agent sends a new call with its path and
query.

| Answer | Meaning | The agent |
| --- | --- | --- |
| `Proxy-Status: rsauthnz; received-status=…` | The provider answered with this status ([RFC 9209](https://www.rfc-editor.org/rfc/rfc9209)). Each other answer is of the site | Reads the answer. On `401`, asks its owner to connect again |
| `202` with `{"instance","expires","page"}` | The permission needs an approval. The provider received nothing | Gives `page` to its owner. After the approval, sends the same call with `Approval-Instance: {instance}` |
| `403` with [`provider-consent`](problems.md#provider-consent) | The owner has no usable connection, or two | Asks its owner to connect |
| `403` with [`budget-spent`](problems.md#budget-spent) | The call is past the budget. The provider received nothing | Waits for the next window |
| `403` with only `{"recovery":"refuse"}` | The grant does not permit the method, the address or the body refuses, or the approval is for another call. The provider received nothing | Does not send the call again |
| `409` | Another commit came first, such as the charge of a parallel call, or the approval ended. The provider received nothing | Sends the call again. For an approval that ended, leaves out `Approval-Instance` |
| `413` | The body is over 1 MiB | Sends a smaller body |
| `500` with `{"recovery":"check"}` | The answer is lost, is over 1 MiB, or repeats the token. The provider can have run the call, and the charge stays | Looks up the result at the provider before a call with an effect |
| `503` with `Retry-After` | The token waits for its [refresh](#refresh-a-grant). The provider API received nothing | Sends the call again |

For an [approval](operation-approval.md), the owner sees the method, the address, the content type, the body, and the
cost. The approval serves that call one time. The body must then be one line of at most 512 bytes that passes the
[text check](parser-limits.md#text-shown-to-a-person), so send JSON with no line breaks. A longer body refuses.
The page does not show the other fields, such as `if-match` and `prefer`.

One commit takes the charge and the approval, with the agent and the method in the audit. The host sends the call only
after it. An [unlink](account-linking.md), a revocation of the grant, or a stop of the agents ends the next call.
A call holds no commit driver while it waits for the provider, but it holds its two bodies, of at most 2 MiB together.
Limit the calls in flight in your server.
For a route of your own, call `auth.provider_call(scope, &call, approval).await?` with the scope of `routes.agent`.

## Sign in from a native application

Use the system browser and a public OpenID Connect client with [S256 PKCE](https://www.rfc-editor.org/rfc/rfc8252.html#section-6).
The application keeps the login binding in memory. It needs no shared provider secret.
Use the Rust API directly. The web routes keep their own HTTPS callback and cookie checks.

1. Register a distinct callback path for each issuer. Use one of the [native redirect types](https://www.rfc-editor.org/rfc/rfc8252.html#section-7).
   - For loopback, bind an available port on `127.0.0.1` or `[::1]` before you configure the client.
     Use the actual port, for example `http://127.0.0.1:55001/oidc/a`. Avoid `localhost` and wildcard interfaces.
     The address has at most 128 bytes. Use ASCII letters, digits, `-._~/` in the path.
   - For claimed HTTPS, register the exact address with the provider and the operating system.
     Verify that the operating system directs it to your application. Omit the query and fragment.
2. Build `rsauthnz::oidc::Config::native(issuer, client_id, redirect, algorithms, freshness)`.
   Supply it to [`identity_providers`](#the-short-path) with custody and the HTTPS function.
   This configuration selects discovery, `ClientAuth::Public`, a query response and S256 PKCE.
   The provider must support authorization codes, S256 and a signed ID token with `nonce` and `auth_time`.
3. Call `auth.provider_start(issuer, ProviderAction::SignIn).await?` with `rsauthnz::auth::ProviderAction`.
   For explicit sign-up, use `ProviderAction::SignUp(&name)`. Keep linking and provider API consent on the web.
4. Open `start.address` in the system browser. Keep `start.binding` private. Use no embedded browser.
5. Check the callback address against the registered address and the listening socket.
   Reject a wrong host, port, path or method. Pass the original query without the leading `?`.
   Call `auth.provider_finish(redirect, Callback::Query(query), &start.binding, None, client).await?`.
   Use `rsauthnz::oidc::Callback` and a `rsauthnz::client::Client` label.
6. Close the listener at completion, cancellation or the ten-minute deadline.
   Only `Some(opened)` gives a committed session. After a lost reply, discard the transaction.

The engine checks the state against the binding and exact address before exchanging the code.
The [explicit path](#start-a-sign-in) uses the same configuration and an in-memory binding.

## Sign in without a browser on the device

A person visits the provider on another device and approves the CLI sign-in.
Use the [public client](#sign-in-from-a-native-application) with `Config::native`.
The provider must advertise `device_authorization_endpoint` and list `urn:ietf:params:oauth:grant-type:device_code` in `grant_types_supported`.
It must accept the requested nonce and include it in a signed ID token.
The client sends an S256 challenge and includes the verifier in each poll.
Check that the provider enforces PKCE if you rely on this protection for device codes.
This profile uses no PAR, JAR, JARM, DPoP or client certificate. An incompatible profile refuses the start.

Before enabling the flow, check the provider's [user-code generation and attempt limits](https://www.rfc-editor.org/rfc/rfc8628.html#section-5.1).
The provider enforces the attempt limit. A client cannot count guesses on the provider's page.
The client accepts 8 to 32 ASCII letters, digits and hyphens, with at least eight letters or digits.
The display format alone gives no guarantee of randomness.

1. Call `auth.device_start(issuer, ProviderAction::SignIn).await?`. Use `ProviderAction::SignUp(&name)` for explicit sign-up.
2. Show `device.verification_uri()` and `device.user_code()` separately to the person who started the request.
   Ask the person to check the provider and application before approval.
   Never log either code or put it in a URL. The CLI keeps the device code private.
3. Wait until the earliest possible clock reading reaches `device.next_poll()` in time since the Unix epoch.
   Stop at `device.deadline()` or when there is no next poll. Drop the device login to cancel.
4. Call `auth.device_poll(&mut device, client).await` once.
   On `Ok(None)`, return to step 3. An early call sends no request.
   On `Ok(Some(opened))`, use the committed session. Device sign-in gives no fresh verification for sensitive changes.
5. Stop on any error or lost reply. Start a new transaction only on a new request from the person.

The [polling interval](https://www.rfc-editor.org/rfc/rfc8628.html#section-3.5) starts at the provider value or five seconds when absent.
Each `slow_down` adds five seconds to all subsequent intervals. The wait starts after each reply.
Expiry uses the earlier of the provider deadline and ten minutes. The store also checks this deadline at commit.

On the explicit path, commit `rp.start_device` and release the binding and the `DeviceRequest` named `start`.
Send `start.request()` once and call `start.finish(binding, fetched, now)`.
Call `device.poll(&rp, &mut store, now).await?` when due. Send only a returned `DevicePoll` request.
Its `finish` method gives either a wait or a verified sign-in for the [account commit](#finish-and-commit-the-sign-in).

## Sign in with FedCM

Federated Credential Management (FedCM) lets a person select a linked identity in the browser.
This option is experimental and off by default. It targets Chromium. The tests use controlled browser and provider replies.
No live provider has completed this check.

Use FedCM only if the provider can issue a signed OpenID Connect ID token directly to this client.
The provider must put the requested nonce and `auth_time` in the token.
FedCM has no code exchange or client authentication. The evidence records no code flow protections.
Keep the protected redirect flow for each issuer that requires those protections.

1. Check the [client protections](#choose-the-client-protections) of the issuer.
   Only `ClientAuth::Basic` or `ClientAuth::Post` with PAR, token binding, JAR and JARM off can opt in.
2. Call `.fedcm("https://b.example", "https://b.example/fedcm.json")?` after `.identity_providers(…)?` and before `.build(…)`.
   Supply the registered issuer and its trusted HTTPS configuration URL without a query, fragment or user information.
   The builder refuses an incompatible profile or a second registration with `Error::Config`.
3. Call [`providerSignIn(issuer)`](browser-adapter.md#the-short-path) from the sign-in button.
   Sign-up and linking always use redirects.

The site commits a ten-minute transaction before it sends the browser a nonce and the HTTP-only binding cookie.
The adapter requests [active mode](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party)
with [`params.nonce`](https://developer.chrome.com/blog/fedcm-chrome-143-updates) and `params.max_age` of 300 seconds.
It sends the ID token once to the [finish route](http-binding.md#the-route-set).
The server uses the same [ID-token checks](#finish-and-commit-the-sign-in) and account commit as the redirect flow.
A different browser transaction, a code transaction or an already consumed transaction cannot finish the sign-in.

On success the adapter returns `"fedcm"` and loads `/`.
Without browser support it starts a redirect and returns `"browser-unsupported"`.
For an issuer without FedCM it uses the redirect address from the options response and returns `"provider-unsupported"`.
Cancellation or a failed check stops sign-in. After a lost finish reply, check `session()`. Never resend the token.

## The flow

The OpenID Connect redirect flow is the authorization code flow of [OpenID Connect Core
1.0](https://openid.net/specs/openid-connect-core-1_0.html), with PKCE S256, `state`, and `nonce`. Implicit and
hybrid flows have no API.

1. **Start.** The commit writes a one-use login transaction. The browser gets a cookie with the 32-byte secret of the
   transaction. Your host sends the pushed authorization request to the provider, and then sends the browser to the
   authorization endpoint with the `request_uri` of the answer.
2. **Callback.** The provider sends the browser back to the redirect URI of the issuer. The engine checks the response
   against the transaction of the cookie, and gives the exchange of the code.
3. **Token request.** The exchange gives the token request, with a client assertion and a DPoP proof that keys in
   custody sign. Your host sends it to the token endpoint, and gives the response to the engine.
4. **Finish.** The engine verifies the ID token with the keys and the algorithm list of the issuer, and gives the
   evidence. The evidence names each client protection that ran.
5. **Commit.** The site commits the transition of the intent of the start, which consumes the transaction.

These are the steps of the default client protections of the
[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html). An issuer that turns a
protection off skips its part ([Choose the client protections](#choose-the-client-protections)).

The issuer of a callback comes only from its transaction, never from the response or the ID token. Each issuer has its
own redirect URI. An advertised `iss` response parameter ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)) is mandatory.
When present, it must name the issuer of the transaction. These two checks stop a mix-up: a response of one provider that comes to the transaction of
another provider refuses before its code goes to a token endpoint.

The transaction record holds no secret. `state`, `nonce`, and the PKCE verifier each are an HMAC-SHA256 tag of the
secret in the cookie. So a response in another browser refuses, which stops a login cross-site request forgery.

## Before you start

- A commit driver on a storage binding ([Storage contract](storage.md)).
- A custody for the client keys ([Hold keys in custody](custody.md)).
- Configure the issuer identifier, client ID and accepted ID token algorithms for each provider.
  Register the client key with the provider or use [automatic registration](#use-federation-trust).
  Only a provider with manual registration can use a client secret.
- A redirect URI for each issuer, which no other issuer of the relying party has.
- For a provider with OpenID Connect Discovery, such as Google, Microsoft Entra, Okta, or Keycloak: HTTPS fetches with
  your own client, deadline, and egress policy. Federation uses the same HTTPS function.
  For static metadata, supply the endpoints and JWK set.

## Configure the issuers

Make each issuer from a `Config`, then make the relying party. `metadata` selects the source of the endpoints and the
keys:

- `Metadata::Discovery(freshness)`: the recommended source. Your host fetches the discovery document of the configured
  issuer, then the JWK set at its `jwks_uri` ([Keep the metadata and the keys fresh](#keep-the-metadata-and-the-keys-fresh)).
  A rotation of the keys of the provider needs no change of your configuration.
- `Metadata::Tenant` uses a shared discovery address and an issuer template for [tenant checks](#choose-a-web-profile).
- `Metadata::UserInfo` sets the authorization, token and authenticated user endpoints. It needs no key set.
- `Metadata::Federation(federation)` uses [federation trust](#use-federation-trust) with automatic registration.
- `Metadata::Static { authorization_endpoint, token_endpoint, pushed_authorization_request_endpoint,
  end_session_endpoint, backchannel_logout_supported, iss_parameter, key_set }`: values of your configuration. The keys change only with the configuration, so use it only for a provider
  whose keys you pin.

This example is also the example of the `rsauthnz::oidc` module documentation, and `cargo xtask test` runs it. It
needs the feature `native-custody`, and `dir` is a directory of your process for the key files:

```rust
use core::time::Duration;

use rsauthnz::crypto::Algorithm;
use rsauthnz::custody::{Custody, FileCustody, Isolation, KeyId};
use rsauthnz::id::Id;
use rsauthnz::jose;
use rsauthnz::limits::Limits;
use rsauthnz::oidc::{Config, Issuer, Metadata, Refresh, RelyingParty, ResponseMode, Security};
use rsauthnz::time::{Reading, ReadingSource};
use rsauthnz::trust::Freshness;
use rscrypto::ChaCha20Rng;

// The client key and the DPoP key of the issuer. The custody opens each one, or makes it at the first run. This
// provider takes ML-DSA-65. For a provider that takes only classical keys, name `Algorithm::Es256` here.
let custody = FileCustody::open(&dir, Isolation::User)?;
let mut random = ChaCha20Rng::from_seed([7; 32]);
let client_key = custody.key(KeyId::from_bytes(*b"oidc-client-key1"), Algorithm::MlDsa65, &mut random).await?;
let dpop_key = custody.key(KeyId::from_bytes(*b"oidc-dpop-key-01"), Algorithm::MlDsa65, &mut random).await?;
// Register this JWK set of the client key at the provider, or serve it at the `jwks_uri` of the client.
let registration = jose::key_set(&[&client_key])?;
assert!(registration.contains(r#""kty":"AKP""#));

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
    security: Security::fapi2(&client_key, &dpop_key),
    redirect_uri: "https://app.example/oidc/accounts",
    verification: rsauthnz::oidc::Verification::Recent,
    response_mode: ResponseMode::Query,
    algorithms: &[Algorithm::MlDsa65, Algorithm::Es256],
    metadata: Metadata::Discovery(freshness),
};
let issuer = Issuer::new(&config, Limits::default())?;
let rp = RelyingParty::new(Id::new("acme", "oidc")?, vec![issuer], Limits::default())?;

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
| `security` | Start with `Security::fapi2(&client_key, &dpop_key)`. [Choose the client protections](#choose-the-client-protections) for the issuer. |
| `redirect_uri` | Each issuer has its own HTTPS address without a fragment. Only a [native client](#sign-in-from-a-native-application) can use loopback HTTP. |
| `verification` | [Verification requirement](#select-the-verification-requirement) for redirects through `Auth`. The explicit `rp.start` call takes its own `max_age`. |
| `response_mode` | `ResponseMode::Query`, or `ResponseMode::FormPost` for a `POST` of the response |
| `algorithms` | Use an empty list for `Metadata::UserInfo`. For OpenID Connect, give the algorithms for the ID tokens and the signed responses: 1 to `ALGORITHMS_MAX` (4). Discovery can only narrow the list: a token of an algorithm that the list or the discovery document lacks refuses, also when the key set holds its key |
| `metadata` | `Metadata::Discovery(freshness)`, `Metadata::Tenant`, `Metadata::UserInfo`, [`Metadata::Federation(federation)`](#use-federation-trust) or `Metadata::Static` with the fields below |
| `authorization_endpoint`, `token_endpoint` (static) | `https://`, with an optional query and no fragment |
| `pushed_authorization_request_endpoint` (static) | `Some` address of the same form for `Par::Pushed`, else `Issuer::new` refuses with `Error::Unsupported(Protection::Par)`. `None` for `Par::Off` |
| `end_session_endpoint` (static) | Set `Some(url)` for [provider sign-out](#sign-out-with-a-provider) or `None` without it. Use an HTTPS origin with a lowercase domain and no default port. Omit logout form fields from the query. |
| `backchannel_logout_supported` (static) | Set `true` for signed logout, otherwise `false`. |
| `iss_parameter` (static) | `IssParameter::Required` if the metadata of the provider has `authorization_response_iss_parameter_supported`, else `IssParameter::Optional`. A response that has `iss` is compared in both cases |
| `key_set` (static) | The JWK set of the provider ([Verify and sign JOSE tokens](jose.md)). It must give a key for each algorithm of the list, else `Issuer::new` refuses with `Error::Keys` |

`freshness` follows the rules of [Choose the times](trust-snapshots.md#choose-the-times): `Issuer::new` refuses other
times with `Error::Trust(trust::Error::Freshness)`. `RelyingParty::new` refuses two issuers with one issuer identifier
or one redirect URI. A relying party has at most `ISSUERS_MAX` (32) issuers.

## Use federation trust

Use [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0-final.html#section-12.1)
when your site and provider belong to a federation that supports automatic registration.
The provider learns the client from its signed Entity Configuration. There is no separate registration request.

1. Publish the site's signed Entity Configuration at `{client_id}/.well-known/openid-federation`. Remove a final slash before adding the suffix.
   Use the exact HTTPS entity ID for `client_id`. Use DNS names and omit queries and fragments from entity IDs.
   Include the callback and the public client keys from `jose::key_set` in `metadata.openid_relying_party`.
   Keep the site's federation signing key separate. The site signs and publishes this document.
2. Select `ClientAuth::PrivateKeyJwt` with the matching client key. Keep `Par::Pushed` or enable `Jar::Signed`.
   The client proves control of the key at the first request. A client secret cannot do this.
3. Obtain the anchor IDs and public federation JWK sets through a trusted channel.
   Configure one or more anchors and list each permitted intermediate. The total limit is eight authorities.
   Each signing key needs a distinct, nonempty `kid`.
4. Set `Federation::algorithms` to the statement signature algorithms you accept.
   Keep the ID token algorithms in `Config::algorithms`. Each list accepts one to four distinct algorithms.

This example continues [the issuer configuration](#configure-the-issuers). Supply the pinned public JWK set as `anchor_jwks: &[u8]`.
The first fetch changes to the provider's Entity Configuration.

```rust
use rsauthnz::oidc::{Federation, TrustAnchor};

let anchors = [TrustAnchor { id: "https://root.example", key_set: anchor_jwks }];
let config = Config {
    client_id: "https://app.example",
    metadata: Metadata::Federation(Federation {
        freshness,
        anchors: &anchors,
        intermediates: &["https://middle.example"],
        algorithms: &[Algorithm::Ed25519],
    }),
    ..config
};
let issuer = Issuer::new(&config, Limits::default())?;
let rp = RelyingParty::new(Id::new("acme", "oidc")?, vec![issuer], Limits::default())?;
let Refresh::Fetch(fetch) = rp.refresh("https://accounts.example", now)? else {
    panic!("a fetch is due");
};
assert_eq!(fetch.url(), "https://accounts.example/.well-known/openid-federation");
```

`Auth` drives the fetches. With the low-level engine, [drive refresh](#keep-the-metadata-and-the-keys-fresh) after each reply.
The engine follows signed `authority_hints` only to configured IDs. It tries shorter paths first and uses configuration order for ties.
Each path can contain two intermediates. The engine checks each delegation from the pinned anchor before using the next fetch endpoint.
The host must apply its egress policy to every URL, including signed endpoints.

One search allows `FEDERATION_FETCHES_MAX` (16) GETs for compact statements of at most 16 KiB each.
Failed paths share the same budget. The engine fetches each statement at most once per search.
One more GET retrieves the provider keys at the resolved `jwks_uri`. Federation signing keys never verify ID tokens by themselves.

The engine checks path length, DNS name constraints and permission for the `openid_provider` role.
It merges policy from the anchor down. Only the immediate superior can override the provider's fields before policy applies.
The [standard operators](https://openid.net/specs/openid-federation-1_0-final.html#section-6.1.3.1)
are `value`, `add`, `default`, `one_of`, `subset_of`, `superset_of` and `essential`.
They apply to the provider endpoints, issuer, registration types, logout flags and [client protection fields](#choose-the-client-protections).
The resolved provider must advertise `automatic` in `client_registration_types_supported` and meet the configured protections.
This profile refuses unsupported provider policy fields, critical extensions, embedded trust chains, trust marks and provider keys outside `jwks_uri`.

The snapshot ends at the earliest `exp` or `iat + max_age` of the statements, including intermediate configurations.
Choose `max_age` for the issue schedule of the federation. A new fetch cannot renew an old signature.
The same relying party rejects older statements and different payloads with the same issue time for each installed issuer and subject pair.
Refresh starts halfway through the remaining lifetime. A failed refresh leaves the previous snapshot usable only until its deadline.

## Choose the client protections

`Security::fapi2(&client_key, &dpop_key)` enables PAR, `private_key_jwt` and DPoP by default.
Choose client authentication and token binding separately for each issuer.

| Protection | Field | What it stops | Cost |
| --- | --- | --- | --- |
| Pushed authorization request ([RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)) | `par: Par::Pushed` | A change of the request in the browser. The browser takes only the client ID and the `request_uri` | One `POST` before the redirect |
| `private_key_jwt` ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)) | `client_auth: ClientAuth::PrivateKeyJwt(&key)` | The theft of a client secret: the client key stays in custody | One custody signature for each request to the provider |
| DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) | `token_binding: TokenBinding::Dpop(&key)` | The use of a stolen code or token by another client. The request binds the code to the key with `dpop_jkt` | One custody signature for each token request |
| [Mutual TLS](#use-mutual-tls) | `client_auth: ClientAuth::TlsClient(method, &identity)` | Client impersonation without the certificate key | One custody signature per full TLS handshake |
| [Certificate binding](#use-mutual-tls) | `token_binding: TokenBinding::Certificate(&identity)` | Use of a stolen token without the certificate key | Shares the same handshake |
| Signed request ([RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)) | `jar: Jar::Signed` | A request that no one can attribute to the client. Off by default | One custody signature for each start |
| Signed response ([JARM](https://openid.net/specs/oauth-v2-jarm-final.html)) | `jarm: Jarm::Signed` | A change of the response in the browser. Off by default | One signature check for each callback |

A provider that lacks a protection needs an explicit downgrade. Turn the protection off, and keep the others:

```rust
let security = Security {
    par: Par::Off,
    ..Security::fapi2(&client_key, &dpop_key)
};
```

The engine never falls back by itself:

- Discovery and federation refuse metadata that lacks a required protection with `Error::Unsupported(protection)`.
  Check the provider configuration and federation policy. A refused update leaves the previous metadata valid only until its deadline.
- A protection that is off never runs, also when the provider advertises it.
- A protection that the provider advertises and then fails refuses the sign-in with `Error::Protection(protection)`:
  a refused pushed request, a token that DPoP does not bind, or a plain response while JARM is on.

Discovery and federation require these fields for each enabled protection.

| Protection | Required metadata |
| --- | --- |
| PAR | `pushed_authorization_request_endpoint` |
| `private_key_jwt` | `private_key_jwt` in `token_endpoint_auth_methods_supported`, and the algorithm of the client key in `token_endpoint_auth_signing_alg_values_supported` |
| DPoP | The algorithm of the DPoP key in `dpop_signing_alg_values_supported` |
| Mutual TLS client authentication | The registered method in `token_endpoint_auth_methods_supported` |
| Certificate binding | `tls_client_certificate_bound_access_tokens: true` |
| Signed request | The algorithm of the client key in `request_object_signing_alg_values_supported`. With `Par::Off`, also `request_parameter_supported: true` |
| Signed response | `jwt` or `query.jwt` for a query response, or `form_post.jwt`, in `response_modes_supported`, and an algorithm of your list in `authorization_signing_alg_values_supported` |

### Use mutual TLS

Mutual TLS authenticates both peers on one connection. The private key stays in [custody](custody.md).
The host needs a TLS client that can sign through `Custody::sign` and confirm the certificate it presented.
Import `TlsIdentity`, `TlsMethod`, `ClientAuth`, `TokenBinding`, `Presented` and `FetchError` from `rsauthnz::oidc`.

1. [Issue a client certificate](certificates.md#issue-a-certificate) with `Usage::Identity` and `Purpose::Client`.
   Use the leaf from the accepted commit. Call `TlsIdentity::new(&handle, leaf_der)?` with its custody handle.
2. Register one [RFC 8705 client method](https://www.rfc-editor.org/rfc/rfc8705.html#section-2) if the certificate authenticates the client.
   - For `tls_client_auth`, choose `TlsMethod::Pki`. Register the subject or an alternative name with the provider.
     Supply the intermediate certificates to your TLS client.
   - For `self_signed_tls_client_auth`, choose `TlsMethod::SelfSigned`. Use the same name and key for issuer and subject.
     Register `identity.key_set()?` as `jwks` or serve it at the registered `jwks_uri`.
     Its `x5c` entry contains the exact certificate. The public key alone cannot register it.
3. Set `Security.client_auth` to `ClientAuth::TlsClient(method, &identity)` for certificate authentication.
   For automatic federation registration or signed request objects, keep `ClientAuth::PrivateKeyJwt(&client_key)`.
4. For certificate-bound tokens, register `tls_client_certificate_bound_access_tokens: true`.
   Set `Security.token_binding` to `TokenBinding::Certificate(&identity)`.
   Use the same certificate and handle if both settings require TLS. You can also combine certificate authentication with DPoP.

For each pushed request, code exchange and refresh, use the exact URL from the request.
The engine checks the ordinary endpoint even when the metadata includes a [mutual TLS endpoint alias](https://www.rfc-editor.org/rfc/rfc8705.html#section-5).
It uses the alias only for mutual TLS. If the alias is absent, it uses the ordinary endpoint.
A pushed request uses mutual TLS only for certificate authentication. A certificate binding needs only the token and API requests.
With static metadata, supply the correct endpoints directly.
The browser, discovery and key requests use their ordinary addresses without a client certificate.

1. Check `request.tls_identity()`. Keep connections separate for each issuer and certificate.
2. For `Some(identity)`, present `identity.certificate()`. Use `identity.key()` as the custody handle for the TLS signature.
   Check the handshake before sending headers or the body. Stop with `FetchError::TlsIdentity` if you cannot confirm the requested identity.
3. Compute `Presented::new(leaf_der)?` from the client leaf that the connection actually used.
   Never infer it from the request. Use `reply.with_certificate(presented)` on the short path.
   On the explicit path, put `Some(presented)` in `Fetched.presented`. Use `None` when the host presented no certificate.

Successful evidence includes `Protection::MutualTls` when the host confirms the certificate on the token connection.
A certificate-bound token uses the `Bearer` scheme. The client treats its contents as opaque.
The [resource server checks the token binding](https://www.rfc-editor.org/rfc/rfc8705.html#section-3) against the client certificate.
The site also checks the certificate before it releases the API header. A replacement certificate requires fresh consent, even with the same key.

For API requests without a client certificate, handle the result of `request.authorization(None)`.

### Choose the algorithm of the client keys

The client key and the DPoP key are keys in custody of `Algorithm::MlDsa65`
([RFC 9964](https://www.rfc-editor.org/info/rfc9964)), `Algorithm::Es256`, or `Algorithm::Ed25519`. Your configuration
names the key and its algorithm. Metadata can confirm or refuse that algorithm. It cannot select a different key.
A provider that accepts only ES256 refuses an ML-DSA-65 key with `Error::Unsupported`.

- Use ML-DSA-65 where the provider takes it. It is a post-quantum signature.
- Use ES256 or Ed25519 only for a provider that takes no post-quantum key. FAPI 2.0 lets a JWT use only PS256, ES256,
  or EdDSA, so the FAPI 2.0 conformance tests need one of these keys. An Ed25519 key signs with the JOSE name `EdDSA`,
  unless the provider names only `Ed25519`.
- An ML-DSA-65 key keeps each protection of FAPI 2.0, but leaves its algorithm list.

An ML-DSA-65 signature is 3,309 bytes, and a DPoP proof also holds the public key of 1,952 bytes. So an ML-DSA-65 DPoP
proof is about 7.3 KB in the `DPoP` field. Many servers limit all the fields of a request to 8 KB, so test the limit of
your provider.

Register the client key at the provider. `jose::key_set(&[&client_key])` gives its JWK set: each key has its JWK
SHA-256 thumbprint ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)) as its `kid`, which each client assertion and
each request object names. During a rotation of the client key, give the current key and the next one.

## Keep the metadata and the keys fresh

An issuer of `Metadata::Discovery` has two fetched documents: its discovery document at
`{issuer}/.well-known/openid-configuration`, and its JWK set at the `jwks_uri` of that document. Each one ends
`max_age` after the start of its fetch, as a [key set](trust-snapshots.md#refresh-the-key-set-of-an-outside-issuer)
does. A start, a callback, and a finish refuse with `Error::Trust(trust::Error::Missing)` or
`Error::Trust(trust::Error::Stale)` while a document is missing or ended.
Each issuer with discovery or federation protects its documents with an internal read-write lock.
The relying party releases the lock before a fetch or a call to custody.

1. Call `rp.refresh(issuer, now)` before each start, or on a timer. It gives `Refresh::Fetch(fetch)` when a document is
   due: with none installed, and after half of its maximum age. The discovery document comes first.
2. Fetch `fetch.url()` with a `GET`. Call `rp.install(fetch, fetched, now)` with the result.
   Use `Ok(Fetched { status, body, presented: None })` only for a complete body.
   On failure, give the typed error as for the [token request](#send-the-token-request).
3. After a successful install, call `refresh` again for the next document. Stop at two GETs for discovery or 17 for federation.
4. Stop on `Refresh::Fresh` or `Refresh::Pending`. A pending request can indicate an active fetch or a retry delay.

A discovery document installs only when its `issuer` is the configured issuer, its `authorization_endpoint`,
`token_endpoint`, and `jwks_uri` are `https://` addresses, its `id_token_signing_alg_values_supported` names an
algorithm of your list, and it gives the metadata of each protection that is on
([Choose the client protections](#choose-the-client-protections)). Its
`authorization_response_iss_parameter_supported` sets the `iss` check. A refusal, a status
other than `200`, and a failed fetch keep the installed document and wait `retry` before the next fetch. The key set
comes only from the `jwks_uri` of the installed document. A change of address invalidates the old keys and any pending reply for them.
A token that names a key URL (`jku`, `x5u`) refuses.

When the provider rotates its keys, the first ID token of the new key gives `Error::UnknownKey` at the finish:

1. Call `rp.unknown_key(issuer, now)`. It gives `Refresh::Fetch(fetch)` unless a fetch of the key set started less than
   `retry` ago, so a flood of tokens with unknown keys makes at most one fetch in each `retry`. On `Refresh::Pending`,
   refuse the sign-in: the human starts again.
2. Fetch and install the key set, then call `exchange.finish(&rp, fetched, now)` again with the same token response. A
   second `Error::UnknownKey` refuses the sign-in.

Choose `retry` short enough for a rotation to verify soon, such as 60 seconds: the first token of a new key verifies at
most `retry` after the last fetch of the set.

## Start a sign-in

1. Call `rp.start(issuer, intent, max_age, &custody, now, random).await`. The custody signs the client assertion of the
   pushed request and the signed request, when they are on. The transaction holds the `Intent`, so its callback serves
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
   the `Authorization`. Another outcome releases nothing: start again.
3. Set the 32 bytes of `binding.as_bytes()` in a `__Host-` cookie of the browser, for example in base64url with
   `site.set_cookie` ([Cookies](http-binding.md#cookies)).
4. Get the address of the browser:
   - `Authorization::Redirect(address)`: use the address.
   - `Authorization::Push(pushed)`: send `pushed.request()` as for the [token request](#send-the-token-request), and
     give the result to `pushed.finish(fetched)`. It gives the address: the authorization endpoint with the client ID and
     the `request_uri` of the answer. A refusal gives `Error::Protection(Protection::Par)`, and the browser goes
     nowhere. Never send the request in the address in its place.
5. Send the browser to the address with a `303 See Other`.

The transaction ends after `LOGIN_LIFETIME` (10 minutes). The request asks for the scope `openid`, the code challenge
`S256`, the `response_mode` and the `max_age` that you chose, and with DPoP the `dpop_jkt` of the DPoP key. With a
signed request, the request is the client ID and a request object of the client key, which holds these parameters and
ends with the transaction.

## Handle the callback

At the redirect URI of each issuer, read the binding from the cookie with `Binding::from_bytes(bytes)`, and call
`rp.callback(store, redirect_uri, callback, &binding, now)`:

- `redirect_uri` is the redirect URI of the route, from your configuration, never from the request.
- `callback` is `Callback::Query(query)` for the query of a `GET` with no `?`, or `Callback::Form(body)` for the
  form body of a `POST`.

The engine checks, in order: the `state` is the state of the binding; the transaction of the state is open; the redirect
URI and the response mode are the ones of its issuer; the `iss` names that issuer; and the response holds no `error`
and one `code`. It gives an `Exchange`.

With `Jarm::Signed`, the response is one `response` parameter: a JWT of the keys of the issuer, of an algorithm of
your list. Its `iss` names the issuer, its `aud` is your client ID, and its claims give the `state`, the `code`, and the
`error`. A plain response refuses with `Error::Protection(Protection::Jarm)`, and a JWT that refuses gives
`Error::Response`. A JWT of a key that the key set lacks gives `Error::UnknownKey`: refresh the key set, and call the
callback again.

## Send the token request

`exchange.request(&rp, None, &custody, now, random).await` gives the token `Request`.
Custody signs the client assertion and DPoP proof when enabled.
Check [the TLS identity](#use-mutual-tls) first. Send a `POST` to `request.url()` with these fields.

- `Content-Type: application/x-www-form-urlencoded` and `Accept: application/json`.
- `Authorization: request.authorization()` when it is `Some`, for a client secret.
- `DPoP: request.dpop()` when it is `Some`.
- The body `request.body()`.

The body and the fields hold the code, the PKCE verifier, the client assertion, the proof, and a client secret: never
log them. The exchange gives one request. A second call refuses with `Error::Requested`, because a second request
could spend the code twice. A lost response is an unknown outcome: the human starts again.

For OpenID Connect, give the result to `exchange.finish(&rp, fetched, now)`. For OAuth, [get the user](#get-the-oauth-user).

- Return `Ok(Fetched { status, body, presented })` only after all checks pass.
  Check framing and checksums. Finish decoding the entire body within the byte limits and deadline.
- Return the applicable `FetchError` on failure. A partial body gives no evidence.

A provider can ask for a DPoP nonce ([RFC 9449, section 8](https://www.rfc-editor.org/rfc/rfc9449#section-8)). It
answers `400` with the error `use_dpop_nonce` and a `DPoP-Nonce` field, and the finish gives `Error::DpopNonce`. This
answer is a refusal, so it spent no code:

1. Call `exchange.request(&rp, Some(nonce), &custody, now, random).await` with the value of the `DPoP-Nonce` field. It gives
   one more request, whose proof holds the nonce.
2. Send it, and give the result to `exchange.finish` again. A second `Error::DpopNonce` gives no more requests: the
   human starts again.

Each fetch of the host goes to a provider over TLS. Use a TLS client that negotiates a hybrid post-quantum key exchange,
such as X25519MLKEM768, where the provider offers one. The engine does not see the TLS session, so it cannot check it.

## Get the OAuth user

`Auth` requests the user automatically. For the explicit API, check `issuer.uses_user_info()`.
Start with `max_age = None`. OAuth uses the same one-use transaction, callback checks and token request.

1. Call `exchange.user_info(&rp, fetched, now)` with the token response.
   A successful response needs a bearer access token. An ID token or an error field stops the exchange.
2. Send the [authenticated GET](#the-short-path) once. For GitHub, the address is `https://api.github.com/user`.
   Limit the decoded response to `USER_INFO_BYTES_MAX` (16 KiB). Never forward the header or send it in a URL.
3. Call `request.finish(fetched, now)` with the complete response before the transaction ends.
   A 200 response with a positive integer `id` gives a `SignIn`. The subject is the decimal ID.
   A malformed or missing ID gives `Error::Claims`. After a lost response, start a new sign-in.
4. [Commit the sign-in](#finish-and-commit-the-sign-in). The evidence gives `Assertion::UserInfo`.
   The engine verified no ID token, and the sign-in gives no logout hint and no fresh verification.
   Only [API consent](#request-provider-api-access) keeps the tokens.

## Finish and commit the sign-in

For OpenID Connect, `exchange.finish` checks the `token_type`: `DPoP` for a request with a DPoP proof, else `Bearer`. A `Bearer` token for a
request with a proof refuses with `Error::Protection(Protection::Dpop)`: the provider did not bind it. Then the finish
verifies the ID token with the current keys and algorithm list of the issuer before it uses a claim, and gives a
`SignIn`:

- The signature, under the profile of its algorithm in the list of the issuer, and the issuer, the audience, `exp`,
  and `nbf` ([Verify and sign JOSE tokens](jose.md)).
- `aud` and `azp`: each audience and any `azp` must be the client ID. The client trusts no other audience.
- `iat`: not more than `CLOCK_SKEW_MAX` (60 seconds) before the start of the transaction, or after the reading.
- `nonce`: the nonce of the transaction.
- `sub`: 1 to 255 bytes of ASCII.
- `auth_time` cannot exceed the latest clock reading plus `CLOCK_SKEW_MAX`.
  When the start sets `max_age`, the token must include this time within `max_age` plus `CLOCK_SKEW_MAX`.

Read `sign_in.evidence().assertion`. Only `Assertion::IdToken` means that the engine verified an ID token.
The other fields of `Federated` are `issuer`, `subject`, optional `sid`, `auth_time`, `acr`, `amr`, `protections`,
and `time`, the reading of the verification. `protections` names each client protection that ran, in the order `Par`,
`PrivateKeyJwt`, `Dpop`, `Jar`, `Jarm`, `MutualTls`. The transaction record holds the protections of the start, so a change of the
configuration before the callback does not change them. A provider identity is the pair of the issuer and the subject. The `acr` and the `amr` are
statements of the provider: the evidence derives no strength and no phishing resistance from them. No other claim, such
as an email address, enters the evidence.

Give the `SignIn` to the site: `site_rp.provider_sign_in` for a sign-in or a sign-up, and `site_rp.link` for a link
([Link provider identities to accounts](account-linking.md)). Each commit reads the transaction at the version of the
callback, ends it, and takes the end of the transaction as its deadline. After the commit, the same callback refuses
with `Error::Transaction`. Only [explicit API consent](#request-provider-api-access) saves access and refresh tokens.

## Outcomes

Each `oidc::Error` implements `transition::Recover`, so `?` gives a `rsauthnz_http::Problem`. For `Restart`, the human starts a new sign-in.
A provider refresh can consume the old token before the reply. Never repeat that request.

| Error | Cause |
| --- | --- |
| `Error::Config` | A value of the configuration is not of its form, or two issuers share an identifier or a redirect URI |
| `Error::Keys` | The key set refuses, or gives no key for an algorithm of the list |
| `Error::Issuer` | The relying party has no such issuer |
| `Error::Api` | Check the configured origin, issuer, client, token binding and allowed scopes. Never downgrade the protection. |
| `Error::Consent` | No usable grant or refresh token. Request consent again. |
| `Error::AccessExpired` | The new access token ended before its first use. Check the clock of the site. |
| `Error::Refreshing` | The [refresh of the grant](#refresh-a-grant) has no reply yet. The API received nothing. Send the request again later. |
| `Error::AnswerUnknown` | The [call of an agent](#let-an-agent-call-a-provider-api) can have run. Look up its result at the provider. |
| `Error::LogoutUnavailable` | No usable endpoint, hint or advertised support. Offer local sign-out. |
| `Error::Logout` | Invalid or consumed logout token. Refuse the request. |
| `Error::LogoutPending` | More pages remain. Only the same valid signed token can continue. |
| `Error::FedCmUnavailable` | The issuer has no FedCM registration. Only a start can select a redirect instead |
| `Error::NativeUnavailable` | Check the authorization code grant, the code response type and S256 support. Keep PKCE enabled. |
| `Error::DeviceUnavailable` | Check the public registration, device grant, device endpoint and client protections. |
| `Error::Name` | The display name of a sign-up is empty, longer than `NAME_BYTES_MAX` (256 bytes), or fails the text check |
| `Error::Unsupported` | The metadata of the issuer lacks a protection that the configuration turns on. The recovery is `Refuse`: turn the protection off, or ask the provider for it |
| `Error::Protection` | The provider failed a protection that it advertises: it refused the pushed request, gave a `Bearer` token for a DPoP request, or gave a plain response while JARM is on |
| `Error::DpopNonce` | The provider asks for a DPoP nonce. Call `exchange.request` once with the nonce |
| `Error::Requested` | The exchange gave its request already, and no `use_dpop_nonce` refusal asks for one more, or a finish came before a request. The recovery is `Refuse` |
| `Error::Response` | The signed response refuses: the `jose::Error` gives the cause |
| `Error::Custody` | The custody refused a signature of the client key or the DPoP key: the `custody::Error` gives the cause. The recovery is `Refuse` |
| `Error::Malformed` | The parameters of the callback are not form encoding within `CALLBACK_BYTES_MAX` (17,408 bytes: a signed response of `jose::TOKEN_BYTES_MAX` and 1 KiB), repeat a parameter, have no code, or a signed response has other parameters |
| `Error::State` | The `state` is missing, or is not the state of the binding: the response is for another browser |
| `Error::Transaction` | No open transaction has the state: it is unknown, or a sign-in consumed it |
| `Error::Expired` | The end of the transaction passed |
| `Error::RedirectUri` | The response came to the redirect URI of another issuer |
| `Error::ResponseMode` | The response came in another response mode than the mode of its issuer |
| `Error::Mixup` | The `iss` is missing while the issuer advertises it, or names another issuer |
| `Error::Provider` | The provider answered with an error, such as `access_denied` |
| `Error::Fetch` | The host could not fetch a token response, discovery document, federation statement or key set. |
| `Error::Fetch(FetchError::TlsIdentity)` | Check the certificate, custody handle and connection pool. Never repeat the request without the certificate. |
| `Error::Document` | A fetched discovery document or key set has another status than `200`, or the discovery document is not a JSON object within `DISCOVERY_BYTES_MAX` (64 KiB), lacks an endpoint, has an address that is not `https://`, or names no algorithm of your list. The installed document stays |
| `Error::Discovered` | The metadata names another issuer. The installed document stays. |
| `Error::Federation` | No valid path supplied usable metadata. Check the anchors, delegations, policy, issue times and automatic registration. |
| `Error::FederationLimit` | A statement or search exceeded a [federation bound](#use-federation-trust). Check the document size and permitted paths. |
| `Error::Trust` | The metadata or key set is unavailable. Inspect `trust::Error` for `Missing`, `Stale`, `KeySet` or `Ticket`. |
| `Error::UnknownKey` | No key of the fetched key set verifies the ID token. Refresh the key set with `rp.unknown_key` and finish again |
| `Error::Token` | Check the status, JSON limits (32 KiB), token type and DPoP nonce (1 to 512 bytes). A code exchange needs an ID token. A provider API grant also needs an access token and a positive lifetime. |
| `Error::IdToken` | The ID token refuses: the `jose::Error` gives the cause, such as `Algorithm`, `Signature`, `Issuer`, `Audience`, or `Expired` |
| `Error::AuthorizedParty` | An audience or an `azp` that is not the client ID |
| `Error::Nonce` | The `nonce` is missing, or is not the nonce of the transaction |
| `Error::IssuedAt` | The `iat` is outside the transaction |
| `Error::AuthTime` | The authentication time exceeds the clock bound or fails the requested maximum age |
| `Error::Claims` | A claim is missing, has another type, or passes its bound, such as more than `AMR_MAX` (8) `amr` values |
| `Error::Record` | A transaction record is not valid, or names an issuer that the relying party no longer has, also at the finish |
| `Error::Time` | The reading has no bound, or a time overflows |
| `Error::Transition` | The proposal of the start refuses |

## Limits

- A start is one commit, from a browser that is not signed in. Limit the rate of starts of one client with the
  admission of your host ([Admit rsauthnz work](admission.md)).
- A callback is one HMAC-SHA256 tag and one keyed read, and with JARM one signature check. A finish is one signature
  check, after the cheap checks of the header: a profile of another algorithm refuses before signature work.
- A start with PAR or a signed request, and each token request, are one custody signature for each key. A client
  assertion ends after `ASSERTION_LIFETIME` (60 seconds). A DPoP proof has the time of the reading as its `iat`, so
  send it at once.
- The secret of the binding, the `state`, the `nonce`, the PKCE verifier, the code, the client secret, the client
  assertion, and the DPoP proof never enter `Debug`, an error, or a log of the engine. The client keys never leave
  custody.
- A discovery document has at most `DISCOVERY_BYTES_MAX` (64 KiB), and a key set the bounds of
  `jose::Profile::with_key_set`. Each issuer has at most one fetch of each document in flight, and at most one key set
  fetch for unknown keys in each `retry`.
- A client leaf has at most 16 KiB. The host owns TLS and its connection limits.
- A device authorization response has at most `DEVICE_RESPONSE_BYTES_MAX` (8 KiB). Each string has at most 2,048 bytes.

## Support

The [profile tests](../../tests/oidc/profiles.rs) use controlled responses and real signatures.
They cover Google, Entra, Apple, GitHub and an additional OpenID Connect registration.
They give no live interoperability result for those providers. Sign in with Apple needs a separate run with a registered key.

The [UserInfo test](../../rsauthnz-http/tests/providers/mod.rs) checks the order of verification and the subject match with controlled responses.

### OpenID Connect relying party plans

On 2026-12-19, the [client](../../tests/oidc/foundation.rs) passed all required tests in five [OpenID Foundation suite v5.3.5](https://gitlab.com/openid/conformance-suite/-/tags/release-v5.3.5) plans.
The run used Ubuntu 26.04.1 arm64, static registration, the authorization code flow, `client_secret_basic`, RS256 and the [UserInfo subject check](#check-the-openid-connect-userinfo-subject).
The links give the suite conditions, verdicts and client decisions. These results confer no formal certification.

| Plan and log | Passed | Optional skips |
| --- | ---: | ---: |
| [Basic](../../tests/oidc/records/2026-12-19/oidcc-client-basic-certification-test-plan.jsonl) | 13 | 1 |
| [Config](../../tests/oidc/records/2026-12-19/oidcc-client-config-certification-test-plan.jsonl) | 5 | 1 |
| [Form Post Basic](../../tests/oidc/records/2026-12-19/oidcc-client-formpost-basic-certification-test-plan.jsonl) | 13 | 1 |
| [RP-initiated logout](../../tests/oidc/records/2026-12-19/oidcc-client-rp-initiated-logout-rp-basic.jsonl) | 3 | 0 |
| [Back-channel logout](../../tests/oidc/records/2026-12-19/oidcc-client-back-channel-logout-rp-basic.jsonl) | 8 | 0 |

The client rejected each unsigned ID token before UserInfo. The suite marked those three optional cases as skipped.
The test clock models a site that started two minutes earlier. All provider requests and token checks use live time.

To repeat the run, use a disposable Linux host with Python 3, OpenSSL and `sudo -n docker`. Start the Docker service first.
The command runs these five plans and the [FAPI 2.0 plans](#fapi-20-relying-party-plans).
The [driver](../../tests/oidc/foundation.py) starts the suite and MongoDB on a private Docker network.
It writes filtered logs under `target/sanitizers/oidf/` and removes the containers and network on exit.

```sh
cargo xtask test -p rsauthnz --test oidc --run-ignored only -E 'test(=foundation::foundation_relying_party_plans)' --no-capture
```

### FAPI 2.0 relying party plans

On 2026-12-19, the [client](../../tests/oidc/foundation.rs) passed all 117 tests of five FAPI 2.0 Final plans in suite v5.3.5.
Each plan used `plain_fapi`, OpenID Connect, pushed requests, a simple authorization request and no grant management.
The client and DPoP keys were ES256 in file custody. The mutual TLS key was Ed25519. The suite signed with PS256.

| Plan and log | Client authentication | Token binding | Request and response | Passed |
| --- | --- | --- | --- | ---: |
| [Security profile](../../tests/oidc/records/2026-12-19/fapi2-security-profile-final-client-test-plan-private_key_jwt-dpop.jsonl) | `private_key_jwt` | DPoP | Plain | 23 |
| [Security profile](../../tests/oidc/records/2026-12-19/fapi2-security-profile-final-client-test-plan-private_key_jwt-mtls.jsonl) | `private_key_jwt` | Certificate | Plain | 21 |
| [Security profile](../../tests/oidc/records/2026-12-19/fapi2-security-profile-final-client-test-plan-mtls-dpop.jsonl) | `tls_client_auth` | DPoP | Plain | 23 |
| [Security profile](../../tests/oidc/records/2026-12-19/fapi2-security-profile-final-client-test-plan-mtls-mtls.jsonl) | `tls_client_auth` | Certificate | Plain | 21 |
| [Message signing](../../tests/oidc/records/2026-12-19/fapi2-message-signing-final-client-test-plan-private_key_jwt-dpop.jsonl) | `private_key_jwt` | DPoP | JAR and JARM | 29 |

Each test signs up, signs in for API access, then calls the protected resource of the suite.
Both sign-ins request only `openid`, because a plan accepts one configured scope.
Each fault ends at the client refusal that the log names. No test was skipped. These results confer no formal certification.
The plans did not cover ecosystem profiles, grant management, rich authorization requests or attestation-based client authentication.

### Other provider tests

The [native tests](../../tests/oidc/native.rs) check IPv4, IPv6, claimed HTTPS, device polling, nonce rejection and account commits.
The [Keycloak test](../../rsauthnz-http/tests/providers/keycloak.rs) passed with Keycloak 26.8.2 on Ubuntu 26.04.1 arm64.
An [HTTP form client](../../rsauthnz-http/tests/providers/keycloak.py) completed native sign-up with IPv4 loopback and claimed HTTPS.
Device sign-in opened the same account as loopback sign-up. Web sign-up passed with query and `form_post` callbacks.
The test checks the claimed HTTPS address. Check the application association on the operating system separately.

To run this test, [prepare the provider](web-example.md#sign-in-with-keycloak).

```sh
cargo xtask test -p rsauthnz-http --test routes --run-ignored only -E 'test(=providers::keycloak::keycloak_accepts_native_device_query_and_form_post_sign_in)'
```

The [mutual TLS tests](../../tests/oidc/tls.rs) use TLS 1.3 with Ed25519 keys in file custody on macOS aarch64.
They check both registration methods, endpoint aliases, one client signature per full handshake and certificate-bound API requests.
The provider runs in the test process. The [FAPI 2.0 plans](#fapi-20-relying-party-plans) also ran `tls_client_auth` and certificate-bound tokens.

The [federation tests](../../tests/oidc/federation.rs) on macOS aarch64 use controlled Ed25519 statements and client keys.
They check automatic registration with pushed requests and signed request objects, delegation, metadata policy, fetch limits, expiry and rollback.
Independent federation interoperability and certification remain unverified.

On macOS aarch64, the route tests use two in-test providers and the memory binding.
The API tests check consent, the scopes of the reply, bearer and DPoP headers, token rotation, lost replies, unlink, full recovery and moves with and without the site secret.
They also check that only one refresh reaches the provider and that unlink blocks its late reply.
The [broker tests](../../rsauthnz-http/tests/agents/broker.rs) check the calls of an agent against a controlled API:
the address, the fields, the token, the budget, a lost answer, one refresh, an approval and an unlink.
For FedCM they check a linked sign-in, a protected redirect, a wrong transaction and replay after commit.
The route tests cover both callback modes, browser binding, account changes, a lost commit reply, key rotation and a nonce challenge.
They check logout scope, replay, renewal, expiry and recovery from an interrupted logout.
The [page cases](portable-core.md#the-page-cases) check the adapter with controlled replies and no live provider.

The engine runs in the tests on this Mac (macOS aarch64), on the memory binding, against two in-test providers with
Ed25519 keys: one that answers in the query and advertises `iss`, and one that answers with form_post and does not. They
cover the authorization request and PKCE S256, `client_secret_basic` and `client_secret_post`, the evidence of a valid
ID token, a mix-up, each refused claim, an algorithm outside the list, an expired transaction, a failed
fetch, another browser and response mode, and the `Debug` output. With discovery, they cover a document of another
issuer, an algorithm that discovery does not name, a failed or invalid refresh of each document, a key outside the
set, a key rotation, a flood of unknown keys, and a token that names a key URL. Against an in-test provider with each
FAPI 2.0 protection, with client keys of a file custody of ML-DSA-65, ES256, and Ed25519, they cover PAR,
`private_key_jwt`, DPoP, the evidence of each protection, a refused pushed request, metadata that lacks a protection,
a `use_dpop_nonce` refusal, a `Bearer` token for a DPoP request, and a signed request and response. The provider of
the tests checks each client assertion, request object, and DPoP proof with the verifiers of this crate, so these tests
show no interoperability. The commits of the site, with the consumption of the transaction, have their own tests
([Link provider identities to accounts](account-linking.md#support)). The [FAPI 2.0 plans](#fapi-20-relying-party-plans) give the conformance result.

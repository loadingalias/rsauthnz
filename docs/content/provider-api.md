# Call a provider API

A person connects their account at a provider, such as GitHub. Your server or their agent then calls the API of that provider.
The site keeps the tokens, sealed in its store. An agent never receives one.

First, [add the provider](provider-sign-in.md). The person needs a [linked identity](provider-sign-in.md#link-identities-to-accounts).

## Request provider API access

1. Register one API origin and its scopes after `identity_providers`:

   ```rust
   let builder = builder.provider_api("https://github.com", "https://api.github.com", &["repo", "offline_access"])?;
   ```

   Write each scope as the provider returns it. Omit `openid`. With no scope, the registration of the client sets the access.
   For access after the first token ends, add `offline_access` at a GitHub OAuth app, Microsoft Entra, Okta, or Auth0.
   Google and a GitHub App need no scope for it.
2. Call `connectProvider(issuer)` of the [browser adapter](browser-adapter.md) from a button. The person consents at the provider.
   The callback saves the tokens and opens a new session of the account. In a session of another account, it refuses.
3. In a route of your site, check your policy first. A provider grant gives no permission at your site. Then get the headers of one request:

   ```rust
   let (access, account) = routes.session(&request).await?;
   let links = routes.auth().provider_links(&account).await?;
   let link = links.iter().find(|link| link.issuer() == "https://github.com").ok_or(oidc::Error::Consent)?;
   let url = "https://api.github.com/user/repos";
   let request = routes.auth().provider_request(&access, link, "GET", url, None).await?;
   ```

4. Send exactly this method and address at once. Set `Authorization` to `request.authorization(presented)?`, and `DPoP` when
   `request.dpop()` gives a proof. `presented` is the client certificate of the connection, or `None`
   ([mutual TLS](provider-sign-in.md#use-mutual-tls)). Follow no redirect, and log no header.

If the provider asks for a DPoP nonce, call `provider_request` again with the nonce as the last argument.
To ask for fewer scopes, start the consent in your own route with `ProviderAction::Api(&["repo"])`.

A new consent replaces the grant. An unlink and a recovery end it. They cannot recall a request that the site sent.
A [move without the site secret](export.md#keys-that-stay-behind) also ends each grant.

### Connect GitHub

- For an OAuth app, name the scopes. With `offline_access`, the access token lives 8 hours and the refresh token 184 days.
  Without it, the connection ends after 300 seconds.
- For a GitHub App, give `&[]`, and keep the expiry of user tokens on. The permissions of the app limit the access.
- Register no scope that another one includes, such as `read:user` with `user`. GitHub returns only the wider scope, so
  the consent refuses. It also refuses when the person removes a scope.
- Add `X-GitHub-Api-Version` and a `User-Agent` to each API request in your [HTTPS function](provider-sign-in.md#send-the-requests).

### Refresh a grant

The first request after the end of the access token refreshes it. One refresh runs at a time.
Keep the deadline of your HTTPS function under 60 seconds.

| Error of `rsauthnz::oidc` | Meaning | Action |
| --- | --- | --- |
| `Refreshing` | A refresh runs, or its reply was lost in the last 60 seconds. The API received nothing | Send the request again later |
| `Consent` | The person has no usable grant, or the provider ended the refresh token | Ask the person to connect again |
| `AnswerUnknown` | The answer to the call of an agent is lost. The API can have run it | Look up the result at the provider |

A provider that rotates refresh tokens can refuse the refresh after a lost reply, and its log can report a reused token.

## Let an agent call the API

The agent calls your site, and the site adds the token of its owner.

1. Let the owner [connect the provider](#request-provider-api-access). An owner with two connected identities at one issuer gets a refusal.
2. Handle `ProviderRequest::Api(call, request)` in your [HTTPS function](provider-sign-in.md#send-the-requests):
   - Send `call.method`, `call.url`, `call.fields`, and `call.body`. Add the fields that the API needs, such as its version.
   - Set `Authorization` and `DPoP` from `request`, as in [step 4](#request-provider-api-access).
   - Refuse an answer over `oidc::API_BYTES_MAX` (1 MiB).
   - Give the fields of the answer with `reply.with_fields(fields)`, each name in lowercase.
3. Let your [policy](authorization.md) permit the call to the person. The action is the HTTP method, and the resource is the issuer.
   The policy sees no path. Register no scope that lets the API give new credentials, because the agent reads each answer.
4. Issue a [grant](grants.md#issue-a-grant) to the agent. Each call costs 1 `rsauthnz.provider:call`:

   ```json
   {
     "resource": "rsauthnz.provider:https://github.com",
     "action": "rsauthnz.provider:GET",
     "budget": { "unit": "rsauthnz.provider:call", "limit": 100, "period": 3600 }
   }
   ```

5. The agent sends its [signed request](http-signatures.md) to `/provider/api/{name}/{path}?{query}` with the method of the call.
   `{name}` is the name of the callback. `GET /provider/api/github/user/repos` calls `https://api.github.com/user/repos`.

The provider receives the body and only these fields of the agent: `accept`, `content-type`, `idempotency-key`, `if-match`,
`if-none-match`, `prefer`, and `range`. The body and the answer have at most 1 MiB each, and the address has at most 2,048 bytes.
The site follows no redirect: for a `link` or a `location`, the agent sends a new call with its path and query.

| Answer | Meaning | The agent |
| --- | --- | --- |
| With `Proxy-Status: rsauthnz; received-status=…` | The provider gave this answer. Each other answer is of the site | Reads it. For `401`, asks its owner to connect again |
| `202` with `{"instance","expires","page"}` | The call needs an approval | Gives `page` to its owner. After the approval, sends the same call with `Approval-Instance: {instance}` |
| `403` [`provider-consent`](problems.md#provider-consent) | The owner has no usable connection, or two | Asks its owner to connect |
| `403` [`budget-spent`](problems.md#budget-spent) | The budget is spent | Waits for the next window |
| `403` with only `{"recovery":"refuse"}` | The grant does not permit this call, or the approval is for another one | Does not send it again |
| `409` | Another commit came first, or the approval ended | Sends the call again, without an approval that ended |
| `413` | The body is over 1 MiB | Sends a smaller body |
| `500` with `{"recovery":"check"}` | The answer is lost, too large, or repeats the token. The provider can have run the call, and the charge stays | Looks up the result at the provider |
| `503` with `Retry-After` | The token waits for its [refresh](#refresh-a-grant) | Sends the call again |

Only the `Proxy-Status` answers and the `500` can have reached the provider.

For an [approval](operation-approval.md), the owner sees the method, the address, the content type, and the body. The body is then
one line of at most 512 bytes, so send JSON with no line break. The page does not show fields such as `if-match` and `prefer`.

An unlink, a revoked grant, or a stop of the agents ends the next call. Each call in flight holds its body and its answer
in memory, so limit the calls in flight. For a route of your own, use `Auth::provider_call`.

This path ran only with controlled replies. Test it with the live provider before you deploy.

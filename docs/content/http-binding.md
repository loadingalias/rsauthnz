# Mount the HTTP binding

`rsauthnz-http` checks the browser requests of a site, and it writes the cookies and the error responses of the site.
It works on `http` 1.x values: `http::Request`, `http::Response`, and `http::HeaderMap`. It depends on no web
framework, server, or runtime. A framework that gives `http::Request` values, such as axum or hyper, calls it with no
conversion.

The binding has two levels. The route set (`Routes`) serves passkey and provider sign-in, sign-up, sign-out and
sessions of an [`Auth`](quickstart.md), with each check of this page. Start there:
[Quickstart: passkeys and sessions](quickstart.md). The checks below are the explicit path for each other route: a
ceremony, such as a [passkey registration](passkeys.md), gives the body to its verifier and commits its transition
([Propose a transition](transitions.md)). The binding checks the request before that work, and it writes the response
after the commit. It writes and reads the cookie of a [browser session](sessions.md).

## The route set

`Routes::new(auth)` serves the routes of an `Auth` at the origin of its relying party, with `SameSite=Lax` cookies.
Call `.with_site(site)` for another `Site`, such as one with `SameSite::Strict`. Mount `routes.serve(request)` as the
fallback of the framework, after the routes of the application. It takes a request whose body the framework read
within its body limit, and gives a `Response<Vec<u8>>`.

| Route | Body | Answer |
| --- | --- | --- |
| `GET /rsauthnz.js` | | The [browser adapter](browser-adapter.md) |
| `GET /rsauthnz-approval.js` | | The [approval component](browser-adapter.md#show-an-approval-with-the-component), `<rsauthnz-approval>` |
| `POST /sign-up/options` | `{"name":"…"}` | The creation options of a new account with the [account name](accounts.md) |
| `POST /sign-up/finish` | `credential.toJSON()` | `{}` after the commit of the first passkey. No session |
| `POST /sign-in/options` | `{}` | The request options. Just after a start of the store: `503` with `Retry-After` |
| `POST /sign-in/finish` | `credential.toJSON()` | `{}` and the session cookie, only after the commit |
| `POST /provider/sign-up` | `{"issuer":"…","name":"…"}` | `{"address":"…"}` and the [provider cookie](provider-sign-in.md#the-short-path) |
| `POST /provider/sign-in` or `POST /provider/link` | `{"issuer":"…"}` | The same address and cookie format. A link needs fresh verification |
| `POST /provider/connect` | `{"issuer":"…"}` | The same address and cookie format, for the consent to the [provider API](provider-sign-in.md#request-provider-api-access) |
| `POST /provider/fedcm/options` | `{"issuer":"…"}` | The cookie and [FedCM](provider-sign-in.md#sign-in-with-fedcm) options `{configURL, clientId, params: {nonce, max_age}}` or a redirect `{"address":"…"}` |
| `POST /provider/fedcm/finish` | Same-origin `application/jwt`, one ID token of at most 16 KiB | `{}` and the session cookie after the commit |
| `GET /provider/callback/{name}` or `POST /provider/callback/{name}` | Query or form from the provider | A callback page. A form needs the authorization endpoint origin. Neither request commits a change |
| `GET /rsauthnz-provider.js` | | The script of the callback page |
| `POST /provider/callback/{name}` | Same-origin `application/octet-stream` from that page | `{}` after the commit. A sign-in, sign-up or API consent sets the session cookie. A link keeps it |
| `POST /provider/sign-out` | Same-origin `{}` | The [logout endpoint and four form fields](provider-sign-in.md#send-the-person-to-the-provider) after local revocation. Keep the body secret. |
| `GET /provider/logged-out` | Returned state | The page checks the state in this tab. |
| `GET /rsauthnz-logout.js` | | The logout return script. |
| `POST /provider/backchannel-logout/{name}` | [Signed provider logout](provider-sign-in.md#accept-a-signed-logout) in a form | Empty `200` on completion or `400` on refusal or interruption. |
| `GET /provider/links` | | `{"links":[{"issuer":"…","subject":"…"}]}` of the signed-in account |
| `POST /provider/unlink` | `{"issuer":"…","subject":"…"}` | `{}` after fresh verification. The last sign-in method stays |
| Each method on `/provider/api/{name}/{path}` | The call of an agent, signed or with a bearer token, with a body of at most `oidc::API_BYTES_MAX` (1 MiB) | The answer of the provider API with `Proxy-Status`, or `202` with `{"instance","expires","page"}` for a call that needs an approval ([Let an agent call a provider API](provider-sign-in.md#let-an-agent-call-a-provider-api)) |
| `POST /sign-out` | `{}` | `{}`, and the cookie ends |
| `GET /session` | | `{"rpId":…,"userId":…,"name":…,"displayName":…}` of the session |
| `GET /sessions`, or `GET /sessions?after=…` with the `next` of the page before | | `{"sessions":[{"key":…,"current":…,"client":…,"started":…,"used":…}],"next":…}`: one page of the sessions of the account, with the client label of each sign-in, such as `"Chrome on macOS"`, its start, and its last use within half the idle time, in seconds since the Unix epoch. `next` is `null` on the last page |
| `POST /sessions/revoke` | `{"key":"…"}` | `{}`. Another session than the one of the request needs a fresh user verification |
| `POST /sessions/assertion` | `{}` | `{}` and a new assertion cookie. It writes no record ([Check an application request without a store read](sessions.md#check-an-application-request-without-a-store-read)) |
| `POST /sessions/renew` | `{}` | `{}` and the cookie of the next identifier |
| `GET /account` | | The names of `GET /session`, `"passkeys":[{"id":…,"name":…,"provider":…,"client":…,"created":…,"used":…,"synced":…,"retired":…}]` with each ID in base64url, the provider of its AAGUID or `null`, the client label and the time of its registration, the day of its last use, whether its provider syncs it, and `retired` for a passkey of a retired algorithm ([Names on the account page](accounts.md#names-on-the-account-page)), the `"sessions"` and the `"next"` of `GET /sessions`, and `"retired":[…]`: the name of each primitive that the site retired ([Retire a broken algorithm](algorithm-retirement.md)) |
| `GET /activity`, or `GET /activity?after=…` with the `next` of the page before | | `{"activity":[{"action":…,"time":…,"client":…,"agent":…}],"next":…}`: one page of the [changes of the access](accounts.md#show-the-activity-of-an-account) of the account, the newest first. `next` is `null` on the last page |
| `POST /passkeys/add/options` | `{}` | The creation options of another passkey. Needs a fresh user verification |
| `POST /passkeys/add/finish` | `credential.toJSON()` | `{}` after the commit of the passkey |
| `POST /passkeys/rename` | `{"id":"…","name":"…"}` | `{}` |
| `POST /passkeys/remove` | `{"id":"…"}` | `{"rpId":…}`: the server never accepts the passkey again. Needs a fresh user verification |
| `POST /account/rename` | `{"name":"…","displayName":"…"}` | The names of `GET /session`. A new account name needs a fresh user verification |
| `POST /account/export` | `{}`, or `{"after":"…"}` with the `next` of the page before | One page of the [export of the account](accounts.md#export-an-account): `{"form":"rsauthnz.account.export.1","accountId":…}`, the names of `GET /session`, `"passkeys"` as in `GET /account` with no `"retired"`, `"links"` as in `GET /provider/links`, `"clis"` as in `GET /clis`, `"sessions"` as in `GET /sessions`, `"agents"` as in `GET /agents`, `"activity"` as in `GET /activity`, and `"next"`, which is `null` on the last page. Only the first page has passkeys, links, and CLIs. Needs a fresh user verification |
| `POST /account/erase` | `{"name":"…"}` | `{"rpId":…,"userId":…}`, and the cookie ends: the account of the session is [erased for good](accounts.md#erase-an-account). `name` must be the name of the account. Needs a fresh user verification |
| `POST /invitations` | `{"name":"…"}` | `{"invitation":…}` after the commit: the value for the recipient, in base64url. Needs a policy of invitations |
| `POST /issuer/rotate` | `{"rotation":"routine"}`, or `{"rotation":"emergency","compromise":"…"}` with the time of compromise in decimal seconds since the Unix epoch | `{}` after the commit of the rotation of the issuer key, with a routine lead of one day ([Rotate the issuer key](custody.md#rotate-the-issuer-key)). Needs a fresh user verification and a permit of `auth::issuer::action()` |
| `POST /invitation/options` | `{"invitation":"…"}` | The creation options of the first passkey of the invitation |
| `POST /invitation/finish` | `credential.toJSON()` | `{}` after the commit of the activation. No session: sign in next |
| `POST /recovery-code` | `{}` | `{"code":…}` after the commit: a new recovery code, which ends the earlier one. Needs a fresh user verification |
| `POST /recover/options` | `{"name":"…","code":"…"}` | The creation options of the passkey of a recovery |
| `POST /recover/finish` | `credential.toJSON()` | `{}` and the session cookie, only after the commit. Each other passkey and session of the account ends |
| `POST /cli/request` | `{"code":"…"}` | The CLI of the user code, for the review: `{"name","account","accountId","fingerprint","loopback","approved"}` |
| `POST /cli/approve` | `{"code":"…","accountId":"…"}` | `{}`, or `{"redirect":…}` for a CLI with a loopback listener. Needs a fresh user verification |
| `POST /cli/decline` | `{"code":"…"}` | `{}`: the request ends |
| `POST /cli/enroll` | CBOR `[name, holder, loopback or null]` | CBOR `[user code, device code]` |
| `POST /cli/poll` | CBOR `[user code, device code, redirect code or null]` | CBOR null while the request waits, or `[account, serial, account name]` |
| `POST /cli/finish` | CBOR `[user code, device code, account, redirect code or null]` | CBOR bytes: the credential of the CLI, only after the commit |
| `POST /cli/credential` | CBOR `[account, serial, holder]` | CBOR bytes: a new credential of the bound CLI |
| `POST /cli/challenge` | CBOR `[account, serial, holder]` | CBOR bytes: the challenge of the next call of the CLI |
| `GET /clis` | | `{"clis":[{"serial":…,"name":…,"fingerprint":…,"expires":…}]}`: the live CLIs of the account, with the serial and the key fingerprint in base64url, and the end in seconds since the Unix epoch |
| `POST /clis/disconnect` | `{"serial":"…"}` | `{}`: the CLI ends, and its next challenge or credential refuses. Needs a fresh user verification |
| `POST /agents/enroll` | JSON of an agent: `{"name","key","loopback"}`, for a first grant `"deadline"`, `"permissions"`, and `"reason"`, and for a hosted agent `"token"`, or `"credential"` and `"proof"` | The device authorization response, whose page is `/agent` (`routes::AGENT_PAGE`). A token needs `Builder::platform` for its issuer, and a credential needs `Builder::workloads` ([Bootstrap a hosted agent](agent-enrollment.md#bootstrap-a-hosted-agent-from-its-workload)). An enrollment with no loopback address and no workload needs `Builder::remote_agents(Remote::ShownCode)` |
| `POST /agents/finish` | JSON of an agent: `{"user_code","device_code","redirect_code"}` | `202` while it waits, and `{}` after the commit of the agent identity |
| `POST /agents/offer` | `{}`, or `{"deadline","permissions"}` for the first grant of the agent that pairs | `{"code":…}` after the commit: a pairing code that the person gives their agent. The pairing writes the identity and the grant together. Needs a fresh user verification |
| `POST /agents/pair` | JSON of an agent: `{"code","key","name"}` | `{"agent","owner","generation"}` after the commit of the agent identity |
| `POST /agents/paired` | The body of `POST /agents/pair` | `{"agent","owner","generation"}` of the pairing, after a lost answer. It commits nothing |
| `POST /agents/rotate` | JSON of an agent: the rotation that both keys sign | `{}` |
| `POST /agents/workload` | `{"name","issuer","subject","claims","deadline","permissions"}`, with `claims` an object of strings | `{"agent","permissions","deadline"}`: the agent and the grant of the workload after the commit, for each of its runs ([Approve a workload once](agent-enrollment.md#approve-a-workload-once)). Needs `Builder::platform` for the issuer, and a fresh user verification |
| `POST /agents/child` | JSON of a parent agent: `{"agent","key","name","deadline","permissions","allowance","nonce","proof"}`, with the parent as `agent` and the key of the child, whose proof covers `agent::child_statement` for the audience of the site | `{"agent","permissions","deadline"}`: the grant of the child after its commit. A grant beyond the grant of the parent or its allowance gets `403`, and a parent at the most live children gets `409` with `{"recovery":"restart"}` ([Let an agent enroll child agents](grants.md#let-an-agent-enroll-child-agents)) |
| `POST /agents/child/end` | JSON of a parent agent: `{"agent","child","nonce","proof"}`, whose proof covers `agent::end_statement` | `{}` after the end of the child, which frees its place |
| `POST /agents/credential` | JSON of an agent: `{"agent","audience","nonce","proof","lifetime"}`, and for a run of an approved workload `"key"` and `"token"` | `{"credential","expires","renew_at"}` after the commit |
| `POST /agents/request` | `{"code":"…"}` | The agent of the user code, for the review: `{"agent","workload","name","fingerprint","route","loopback","approved","created","ends","account","accountId","grant"}`. `grant` is the first grant that the agent asks for, `{"reason","deadline","permissions"}`, or `null`. `workload` is `{"issuer","subject","claims"}` or null, and `route` is `loopback`, `workload`, or `code` |
| `POST /agents/approve` | `{"code":"…","accountId":"…"}`, and `"deadline"` and `"permissions"` for the first grant: the request of the agent or a narrower grant | `{"redirect":…}` to the loopback listener of the agent, or `{}`. The finish writes the identity and the grant together. Needs a fresh user verification |
| `POST /agents/decline` | `{"code":"…"}` | `{}`: the request ends |
| `POST /agents/revoke` | `{"agent":"…"}` | `{}`: the agent and each of its grants end. `202` with the answer of `GET /grants/pending` while an open hold can still commit its effect ([A revocation waits for each open hold](grants.md#a-revocation-waits-for-each-open-hold)) |
| `POST /agents/stop` | `{}` | `{}`: the one stop. Each agent of the account and each of their grants end in one commit, for any number of agents, and each next request of those agents refuses. The account enrolls and grants again after it. `202` as `POST /agents/revoke`. An account with no agent gets `403` |
| `GET /agents`, or `GET /agents?after=…` with the `next` of the page before | | `{"agents":[{"agent","workload","name","fingerprint","route","created","grant"}],"next":…}`: one page of the agents, from at most 64 records of the account. `next` is `null` on the last page. Show the `workload` `{"issuer","subject","claims"}` first: it is null for an agent that gave none, and the `name` is a claim of the agent. `claims` has members only for a workload that the account approved for each run. `fingerprint` is null for such a workload and for an OAuth client. `route` is also `pairing`, `child`, or `client`. `grant` is `{"revision","parent","permissions","allowance","deadline","issued","lastUse","spent"}`, or null for an agent with no access. `parent` is the agent that enrolled a child, or null, and `allowance` is `{"children","depth","approval"}`, or null. Each permission is `{"resource","action","approval","budget"}`, with `budget` null or `{"unit","limit","period","threshold","since"}`. `spent` gives the current window of each budget: `{"resource","action","start","end","sum"}` |
| `POST /grants` | `{"agent":"…","deadline":…,"permissions":[{"resource","action","approval","budget"}]}` | The grant after the commit, with the permissions that the policy permits. Needs a fresh user verification. `budget` is optional: `{"unit","limit","period","threshold"}`, with no `period` for one window of the whole grant and no `threshold` for none ([Set a budget](grants.md#set-a-budget)). A `threshold` with `"approval":true` refuses. `allowance` is optional: `{"children","depth","approval"}`, which lets the agent enroll child agents, with `"approval":true` for an approval of each operation of a child |
| `POST /grants/revoke` | `{"agent":"…"}` | `{}`: the next request of the agent refuses. `202` as `POST /agents/revoke` |
| `POST /backend` | CBOR `[credential, proof, call]` of a backend in another process, at most 64 KiB | The answer to the call, in CBOR: the assertion keys, the check of the request of an agent, or a hold. `rsauthnz_http::Backend` is the client ([Check and hold from a backend in another process](backend.md)). `400` refuses the backend, never the agent. Needs `Builder::workloads` |
| `GET /grants/pending?agent=…` | | `{}`, or `202` with `{"until":…,"holds":[{"operation","agent","deadline"}]}`: at most 64 open holds that the end or the change of the grant covers, each operation in base64url and each time in Unix seconds. It answers `{}` only after the settlement of each covered hold, not at `until` ([A revocation waits for each open hold](grants.md#a-revocation-waits-for-each-open-hold)). With no query, of the stop of the account |
| `POST /oauth/authorization` | `{"query":"…"}` | The OAuth request of the consent page (`routes::CONSENT_PAGE`): `{"client","resource","requested"}`, or `{"redirect":…}` for a request that is not valid. `client` is `{"id","name","described"}`: `described` is the host of the metadata document of the client, or `null` for a configured client. While 8 documents are in fetch, `503` with `Retry-After: 1` |
| `POST /oauth/approve` | `{"query":"…","deadline":…,"permissions":[…]}` | `{"redirect":…}` to the client with its code. Each permission names a requested action. Needs a fresh user verification |
| `POST /oauth/deny` | `{"query":"…"}` | `{"redirect":…}` to the client with `access_denied` |
| `POST /oauth/token` | The form of a token request: `authorization_code`, `refresh_token`, or the JWT bearer grant of an ID-JAG, with an optional `DPoP` field | The token response with a new refresh token, or the OAuth error with its code ([Refresh a token](bearer-bridge.md#refresh-a-token)). With a DPoP proof, the token has the type `DPoP` and the key binds it ([Bind a token to a key of the client](bearer-bridge.md#bind-a-token-to-a-key-of-the-client-dpop)) |
| `POST /oauth/introspect` | The form `token=…` of a resource server of reference tokens, with its HTTP Basic credentials | The introspection answer of RFC 7662: `{"active":true,…}` or `{"active":false}`. Wrong or missing credentials get `401` with `WWW-Authenticate: Basic` ([Introspect a reference token](bearer-bridge.md#introspect-a-reference-token)) |
| `GET /.well-known/oauth-authorization-server`, `GET /.well-known/oauth-protected-resource…` | | The metadata of the bridge (RFC 8414 and RFC 9728) |
| `POST /access/v1/evaluation`, `POST /access/v1/evaluations` | The evaluation request of AuthZEN 1.0, with the secret of an enforcement point as a bearer token | The decisions of the authorization policy ([Answer the decisions of another service](#answer-the-decisions-of-another-service)) |
| `GET /.well-known/authzen-configuration` | | The metadata of the decision point of AuthZEN 1.0 |
| `GET /.well-known/ssf-configuration` | | The metadata of the transmitter of [security events](events.md). Needs `Builder::events` |
| `GET /ssf/keys` | | The JWK set of the keys that sign the events |
| `GET`, `POST`, `PATCH`, `PUT`, or `DELETE /ssf/stream`, `GET` or `POST /ssf/status`, `POST /ssf/verify` | JSON of a receiver, with its secret as a bearer token | The stream of the receiver ([Manage a stream](events.md#manage-a-stream)) |
| `POST /ssf/poll` | The poll request of RFC 8936, with that secret | `{"sets":{…},"moreAvailable":…}` at once ([Get the events with a poll](events.md#get-the-events-with-a-poll)) |
| `GET /audit/receipt?txn=…` | The secret of an auditor as a bearer token | The [receipt](receipts.md) of the commit as `application/cbor`, or `204` with `Retry-After` before a checkpoint covers it. Needs `Builder::receipts` |
| `GET /audit/checkpoint`, `GET /audit/checkpoint?size=…` | That secret | The last checkpoint, with the proof from the checkpoint of the size |
| `GET /audit/keys` | | The `COSE_KeySet` of the keys that sign the checkpoints |
| `GET /approvals` | | `{"approvals":[…],"requests":[…]}`: what waits for the decision of the account, at most `approval::OWNER_PENDING_MAX` (16) items together, each kind in the order of its end. An approval has the members of an operation of `POST /approvals/review`. A request has the members of `POST /grant-requests/review`, with no `"held"` ([List what waits for the owner](operation-approval.md#list-what-waits-for-the-owner)) |
| `POST /approvals` | JSON of an agent, signed or with a bearer token: `{"resource","action","type","version","values"}`, with each value of a [declared type](operation-approval.md#declare-a-type-of-operation) under the name of its field. Each value is a string, and a number is its decimal digits: a JSON number refuses | `{"instance","expires","page"}` after the commit of a pending instance. A type that the site does not declare, or a value outside its kind, gets `403` before any commit. `page` is the address of the approval page of the application (`Builder::approval_page`) with `?instance=` ([Serve approvals through `Auth`](operation-approval.md#serve-approvals-through-auth)). An agent that holds `approval::PENDING_MAX` (8) instances, an agent whose owner holds `approval::OWNER_PENDING_MAX` (16), and an agent in the cool-down after a denial (`approval::COOL_DOWN`, 5 minutes) each get `409` with `{"recovery":"restart"}`, and ask again later |
| `POST /approvals/status` | JSON of an agent: `{"instance":"…"}` | `{"status":"pending"}`, `{"status":"approved"}`, or `{"status":"denied"}`: the agent stops the operation. An instance that ended answers `409` with `{"recovery":"restart"}` |
| `POST /approvals/review` | `{"query":"?instance=…&instance=…"}`, the query of the approval page | The pending instances of one agent for their owner, at most `approval::PENDING_MAX` (8): `{"agent","expires","set","operations","options"}`. Each operation is `{"instance","audience","action","resource","operation","expires"}`, with the card data of the operation, `{"type","version","title","descriptor","fields"}`, each value a string as in `POST /approvals`. `expires` is the earliest end, `set` is the text of the set for the approval and the denial, and `options` are the request options of one passkey assertion over the challenge of the set. An instance that ended is not in the set. A query with more than 8 instances, one instance twice, or instances of two agents gets `403` before any read. A session of another account gets `403` |
| `POST /approvals/approve?set=…` | `credential.toJSON()` | `{"instances":[…]}` after the commit of the approval, with each approved instance. An instance that ended after the review gets none. The passkey is of the owner, with user verification |
| `POST /approvals/deny` | `{"set":"…"}` | `{}` after the commit of the denial of each pending instance of the set by the owner. A session of another account gets `403` |
| `POST /grant-requests` | JSON of an agent with no credential: `{"agent","deadline","permissions","reason","nonce","proof"}`, whose proof covers `approval::ask_statement` for the audience of the site | `{"request","expires","page"}` after the commit, with the address of the approval page with `?request=`. The request shares the slots, the denial, and the cool-down of `/approvals` |
| `POST /grant-requests/status` | JSON of an agent: `{"request":…}` | `{"status":"pending"}`, `{"status":"granted"}`, or `{"status":"denied"}` |
| `POST /grant-requests/review` | `{"request":…}` | `{"request","agent","name","reason","deadline","expires","permissions","held"}`: `"held"` lists the permissions that the owner holds now, the only ones that an approval grants |
| `POST /grant-requests/approve` | `{"request":…}`, or `{"request","deadline","permissions"}` for a narrower grant | The grant, as for `POST /grants`. Needs a fresh user verification |
| `POST /grant-requests/deny` | `{"request":…}` | `{}` after the commit of the denial |

Each other path gets `404` with no body. A browser change passes `site.check_change` with at most `routes::BODY_BYTES_MAX` (16 KiB).
Back-channel logout uses a signed form of at most `oidc::LOGOUT_BYTES_MAX` (16,397 bytes) and ignores cookies. The cookie is `__Host-session` (`routes::SESSION`). A fresh user verification is
a sign-in with user verification at most 5 minutes old ([Fresh user verification](accounts.md#fresh-user-verification)).
An invitation needs the authorization policy of the application: `Auth::builder(…).authorization(policy)`. The policy
permits `auth::invite_action()` on `auth::invite_resource()`, and the store holds the record of its version. With no
policy, the invitation routes answer `403` with `{"recovery":"refuse"}`. The CLI routes need the issuer key of the CLI:
`Auth::builder(…).issuer(custody)`, and a CBOR route of a CLI passes `machine_cbor` and takes no session
([Enroll the CLI from a browser](cli.md#enroll-the-cli-from-a-browser)). A call of a bound CLI to a route of the
application goes through `auth.admit_cli(credential, proof, &call)`.

| Refusal | Answer |
| --- | --- |
| No free commit driver and no place in the queue, the share of one passkey is full, the replay share of an agent key or the replay store holds only live records, the commit budget is empty, the sign-in options wait for the replay floor, the custody cannot serve now (`custody::Error::Unavailable`), another call refreshes the provider token, or the key set or the snapshot of a hosted agent does not serve: it is missing or stale, or a fetched body did not install | `503`, `Retry-After: 1`, `{"recovery":"restart"}`. Nothing committed |
| A cookie that serves no session: unknown, ended, or reused | `403`, `{"recovery":"refuse"}`, and the cookie ends |
| No session cookie | `403`, `{"recovery":"refuse"}` |
| A commit that conflicts, or whose lost reply the driver proves uncommitted | `409`, `{"recovery":"restart"}` |
| A commit whose outcome stays unknown | `500`, `{"recovery":"check"}`. No cookie |
| Each other refusal | The problem of its recovery ([Return a problem](#return-a-problem)) |

In a route of the application, `routes.session(&request).await` gives the session and its account, or the `Problem`
of the refusal. `routes.auth()` gives the `Auth` for an operation of the explicit path: `auth.slot().await` takes a
commit driver of its pool, and `slot.commit(proposal, plan, now)` commits on it. `routes::problem(error)` gives the
`Problem` of an error of the `Auth`. [Run the web example](web-example.md) adds the status call of a CLI this way.

The routes of sign-up, sign-in, an added passkey, an activation, and a recovery give their ceremony the client label of
the `User-Agent` field of the request, so the account page names each passkey and session
([Names on the account page](accounts.md#names-on-the-account-page)). The record keeps only the label.

## Before you start

- Know the origin of the site: `https://` and a domain name, with an optional port. For development, `http://localhost`
  with an optional port is also an origin. The origin comes from the configuration of the host, never from a request.
- Read each request body with the body limit of your framework before you give the request to the binding. The
  binding takes a body that is in memory: `Request<B>` with `B: AsRef<[u8]>`, for example `Vec<u8>` or `bytes::Bytes`.
  An upload of an agent can stay outside memory
  ([Check an upload before you read it](http-signatures.md#check-an-upload-before-you-read-it)).
- Serve the site to browsers that send `Origin` and `Sec-Fetch-Site` with each state change. Current Chrome, Edge,
  Firefox, and Safari send both. A state change from a client with no `Sec-Fetch-Site` refuses.

## Mount it

The explicit path, for a route that the route set does not serve:

1. At startup, build one `Site` with `Site::new(origin)`. Its cookies have `SameSite=Lax`. Call
   `.same_site(SameSite::Strict)` to change it.
2. Before each state change, and before other work, call `site.check_change(&request)`. For a JSON body, call
   `site.json_change(&request, bytes_max)` in its place: it also checks the body and gives its bytes. A refusal is
   a `Problem` ([Return a problem](#return-a-problem)).
3. Commit the transition of the ceremony. For each outcome other than an accepted one, return
   `problem(recovery)` with the recovery of the outcome (`Outcome::recovery`).
4. After the commit accepts, write the response. Release a session with `site.set_session` on the headers of the
   response, and end it with `site.clear_cookie`. Read the session of a request with `name.session(request.headers())`,
   and another cookie with `name.find(request.headers())`. Write another cookie with `site.set_cookie`.
5. To send the browser to another page of the site, return `redirect(path)`.
6. Each response has a `Vec<u8>` body. Give it to your framework with `Response::map`, which converts the body into
   the body type of the framework.

[Run the web example](web-example.md) mounts the route set and the explicit checks on axum.

This example is also the example of the `rsauthnz_http` crate documentation, and `cargo xtask test` runs it:

```rust
use core::time::Duration;

use http::Request;
use rsauthnz::transition::Recovery;
use rsauthnz_http::{CookieName, Site};

const SESSION: CookieName = CookieName::new("session").expect("a token");

// The origin comes from the configuration of the host, never from a request.
let site = Site::new("https://app.example")?;

// A ceremony of the browser adapter, with the body that the framework read within its body limit.
let finish = Request::post("/passkey/finish")
    .header("origin", "https://app.example")
    .header("sec-fetch-site", "same-origin")
    .header("content-type", "application/json")
    .body(br#"{"id":"AQID"}"#.to_vec())?;
let body = site.json_change(&finish, 16 * 1024)?;
assert_eq!(body, br#"{"id":"AQID"}"#);

// After its transition commits, the response releases the session in a cookie.
let mut response = rsauthnz_http::json(b"{}".to_vec());
site.set_cookie(response.headers_mut(), SESSION, b"c2Vzc2lvbg", Duration::from_secs(8 * 60 * 60))?;
assert_eq!(
    response.headers()["set-cookie"],
    "__Host-session=c2Vzc2lvbg; Path=/; Max-Age=28800; Secure; HttpOnly; SameSite=Lax"
);

// A form of another site refuses before any work. The body holds only the recovery.
let forged = Request::post("/sign-out")
    .header("origin", "https://attacker.example")
    .header("sec-fetch-site", "cross-site")
    .body(())?;
let response = site.check_change(&forged).unwrap_err().response();
assert_eq!(response.status(), 403);
assert_eq!(response.body(), br#"{"recovery":"refuse"}"#);

// The server looked up a commit whose response was lost, and its outcome stays unknown. The browser loads the current
// state, and does not send the request again.
assert_eq!(rsauthnz_http::problem(Recovery::Lookup).body(), br#"{"recovery":"check"}"#);
```

## The state change check

A browser sends the cookies of the site also with a request that another site makes, such as a form post. This is a
cross-site request forgery (CSRF). `check_change` admits a state change only from a page of the site:

- The method is not safe. `GET`, `HEAD`, `OPTIONS`, `TRACE`, and `QUERY` refuse, because a link of another site can
  send them. A safe request never changes state.
- `Origin` is in the request once, and it is equal to the origin of the site.
- `Sec-Fetch-Site` is in the request once, and it is `same-origin`. A sibling subdomain is `same-site`, so it refuses.

The browser sets both headers, and no script can set them. Thus the check needs no token, no key, and no state. It
costs two header comparisons. `json_change` also refuses each body that is not `application/json`, with no parameter
or with `charset=utf-8`. A form of another site cannot send that type, and a script of another site can send it
only with a CORS permission of the site.

The binding compares `Origin` with the origin of the site in the form that a browser sends: lowercase, with no
default port and no final `/`. Thus `Site::new("https://App.Example:443/")` admits `Origin: https://app.example`.
`Site::new` refuses an origin with a path, a query, user information, or an IP address, and an `http://` origin other
than `http://localhost`.

## The check of a client that is no browser

An agent or a CLI is no browser, and its routes take no session ([Enroll an agent](agent-enrollment.md)).
`machine_json(&request, bytes_max)` admits the JSON body of such a client, and `machine_cbor(&request, bytes_max)` its
CBOR body:

- The method is not safe.
- The request has no `Origin`, no `Sec-Fetch-Site`, and no `Cookie`.
- `Content-Type` is `application/json`, with no parameter or with `charset=utf-8`, or `application/cbor` for
  `machine_cbor`, and the body has at most `bytes_max` bytes.

A browser sends `Origin` and `Sec-Fetch-Site` with each state change, and no script can remove them. Thus no page of
any site can send this request with the cookies of a human.

## Signed requests of an agent

An agent can sign each request with its key and its agent credential, as RFC 9421 defines. The binding maps the
profile of `rsauthnz::httpsig` to `http::Request` values ([Sign the requests of an agent](http-signatures.md)):

| Operation | Use |
| --- | --- |
| `sign_request(&custody, &handle, &credential, &mut request, lifetime, now, &mut random).await` | The agent: signs the request with its key in custody, and adds the four fields of the signature, each marked sensitive |
| `signature_draft(&key, &credential, &request, &nonce, lifetime, now)`, `add_signature(request.headers_mut(), &signed)` | The same in two steps, for a key in no custody |
| `verify_signature(&profile, &request, now)` | The server: the `httpsig::Checked` signature, whose replay insert gives the `Evidence` of the agent. It reads no authority, so a proxy can change `Host` |

`?` converts each refusal into a problem with the recovery `Refuse` ([Return a problem](#return-a-problem)).

## Endpoints of the bearer bridge

Module `rsauthnz_http::bridge` serves the OAuth endpoints of the bearer bridge for a client that cannot enroll a key,
such as an MCP client ([Issue access tokens to an MCP client](bearer-bridge.md)):

| Operation | Use |
| --- | --- |
| `refusal(refusal)` | The response of a refused authorization request: `400 Bad Request` with `{"error":"<code>"}` before the client is known, else a `303 See Other` to the client |
| `client_redirect(&location)` | A `303 See Other` to the client, such as the redirect of an approval |
| `token_body(&request)` | The form body of a token request: a `POST` of `application/x-www-form-urlencoded` of at most 8 KiB |
| `token(&token)` | The token response, `200 OK` |
| `token_error(&error)` | The error of the token endpoint: `401` for `invalid_client`, else `400`, with `{"error":"<code>"}` |
| `bearer_token(&request)` | The resource server: the token of one `Authorization: Bearer` field |
| `unauthorized(Some(metadata_url), had_token)` | The resource server: `401 Unauthorized` with the challenge of RFC 9728. `None` is for a site with no metadata |

`SERVER_METADATA` and `RESOURCE_METADATA` give the paths of the metadata documents.

## Answer the decisions of another service

A service in another process or language is an enforcement point: it authenticates its caller, and it asks the site
for the decision. The route set serves the evaluation endpoints of the [OpenID AuthZEN Authorization API
1.0](https://openid.net/specs/authorization-api-1_0.html) for it. The answer comes from the authorization policy of
the `Auth`, compiled or [stored](policy.md), through `auth.evaluate`.

1. Make one secret for each enforcement point with `rsauthnz::bridge::introspection_secret(&mut random)`. It gives the
   text of the secret and its SHA-256 digest.
2. Give the digests to the builder: `.enforcement(vec![digest])`. With none, each path below answers `404`.
3. Give the text to the service. It sends `Authorization: Bearer <secret>` with each request, over TLS.

A request names a subject, an action, and a resource:

| Member | Value |
| --- | --- |
| `subject.type` | `human` or `workload` |
| `subject.id` | The text form `namespace:value` of the principal |
| `subject.properties` | The authentication that the enforcement point verified: `user_verified` and `phishing_resistant`, each `true` or `false`, and `auth_time` in seconds since the Unix epoch. A missing property states nothing |
| `action.name` | The text form `namespace:value` of the action |
| `resource.type`, `resource.id` | The namespace and the value of the resource |

```json
{
  "subject": {
    "type": "human",
    "id": "app.example:alice",
    "properties": { "user_verified": true, "phishing_resistant": true, "auth_time": 1800000000 }
  },
  "action": { "name": "acme.doc:read" },
  "resource": { "type": "acme.doc", "id": "1" }
}
```

`POST /access/v1/evaluation` answers `{"decision":true}` or `{"decision":false}`. The decision is `true` only when
the policy permits the principal the action on the resource now, and the stated authentication meets the requirements
of the permit. A part that names no identifier of the site gives `false`, such as a subject of the type `agent`: the
access of an agent needs its credential ([Signed requests of an agent](#signed-requests-of-an-agent)). The route
ignores `context` and each other property, because a claim of the caller is not evidence.

`POST /access/v1/evaluations` takes `"evaluations":[…]`, at most 64. Each evaluation takes each part that it does
not have from the top level of the body. The answer is `{"evaluations":[{"decision":…},…]}` in the order of the
request. `options.evaluations_semantic` is `execute_all` (the default), `deny_on_first_deny`, or
`permit_on_first_permit`: the last two stop at the first decision that they name. A body with no evaluation is one
evaluation.

| Answer | Cause |
| --- | --- |
| `200` | The decisions |
| `400` | A body that is not valid JSON within the limits, an evaluation with no subject, action, or resource, a part with no `type`, `id`, or `name`, or another semantic |
| `401` with `WWW-Authenticate: Bearer` | No secret of an enforcement point |
| `403`, `413`, `415` | The [check of a client that is no browser](#the-check-of-a-client-that-is-no-browser) refuses the request |
| `404` | The site has no enforcement point |
| `409`, `503` | A read of the store failed, or the host is busy. Send the request again |

The body has at most 16 KiB, six levels of nesting, eight members in one object, and 2,176 bytes in one string. The
answer has the `X-Request-ID` of the request. `GET /.well-known/authzen-configuration` gives `policy_decision_point`,
`access_evaluation_endpoint`, and `access_evaluations_endpoint` at the origin of the site. The search endpoints of
AuthZEN are not served.

## Cookies

Each cookie of the binding is a `__Host-` cookie: `CookieName::new("session")` is the cookie `__Host-session`. A
browser takes a `__Host-` cookie only from a secure origin, with `Secure`, `Path=/`, and no `Domain`. Thus another
host, such as another subdomain, cannot set it. `set_cookie` writes each attribute:

```text
__Host-session=c2Vzc2lvbg; Path=/; Max-Age=28800; Secure; HttpOnly; SameSite=Lax
```

- `SameSite` is the value of the site. With `Lax`, a link from another site, such as a link in an email, arrives
  with the session. With `Strict`, it arrives with no session. `None` is not a value.
- `Max-Age` is the lifetime that you give, in whole seconds. `clear_cookie` writes an empty value with `Max-Age=0`.
- The value is your text: visible ASCII other than `"`, `,`, `;`, and `\`. A value with another byte refuses with
  `Error::CookieValue`, so a value cannot add an attribute.
- `set_cookie` and `clear_cookie` also set `Cache-Control: no-store`, so that no cache gives the cookie to another
  user.
- The field is sensitive: the debug output of the headers shows `Sensitive` in place of the value.

`find` reads each `cookie` field of the request, because HTTP/2 and HTTP/3 can split the cookies into several fields.
A cookie with no prefix, or with another prefix such as `__host-`, is not the cookie of the site. A cookie that is in
the request twice refuses with `Refusal::Cookie`.

### The session cookie

`site.set_session(headers, name, identifier, max_age)` writes a session identifier as 139 base64url characters, with
the attributes above. `name.session(headers)` reads it back as an `Identifier`, or `None` when the request has no
such cookie. Both encode with the base64url kernels of rscodec that have data-independent timing, because the
identifier is a bearer value. A value that is not the base64url text of 64 bytes refuses with `Refusal::Cookie`.
After a refusal, clear the cookie with `clear_cookie` and treat the request as signed out: the browser cannot change
an `HttpOnly` cookie. `set_session` refuses with `Error::Dit` when the build cannot encode with data-independent
timing, as on an AArch64 target where rscodec cannot detect DIT.

On `http://localhost`, headless Chrome 159 kept the `__Host-` cookies, and Safari 27.2 omitted the session cookie after
a passkey sign-in ([Use HTTPS on localhost](web-example.md#use-https-on-localhost)). A browser that does not treat
`http://localhost` as a secure origin does not keep the cookie.

## Responses

Each response of the binding has `Cache-Control: no-store`.

| Operation | Response |
| --- | --- |
| `json(body)` | `200 OK`, `Content-Type: application/json` |
| `waiting()` | `202 Accepted`, `Retry-After: 5`, and `{"interval":5}`: the answer to the finish of an agent that waits ([Enroll an agent](agent-enrollment.md#enroll-with-the-user-code)) |
| `redirect(path)` | `303 See Other` to `path` |
| `related_origins(&rp)` | `200 OK`, the document of the related origins of a relying party, for `RELATED_ORIGINS` (`/.well-known/webauthn`) ([Serve several domains](browser-adapter.md#serve-several-domains)) |
| `browser_module()` | `200 OK`, `Content-Type: text/javascript; charset=utf-8`: the [browser adapter](browser-adapter.md) |
| `approval_component()` | `200 OK`, `Content-Type: text/javascript; charset=utf-8`: the [approval component](browser-adapter.md#show-an-approval-with-the-component). It imports `./rsauthnz.js`, so serve it next to `browser_module()` |
| `problem(recovery)` and `Refusal::response` | A problem body ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)), `Content-Type: application/problem+json` |

`redirect` takes only a path of the site. A target that does not start with one `/`, or that has a `\`, a space, or a
byte that is not visible ASCII, refuses with `Refusal::Redirect`. A browser reads `//host`, `/\host`, and a path with
a tab or a line break as another host.

A problem body holds only its recovery, never a byte of the request:

| Recovery | Status | Body | The client |
| --- | --- | --- | --- |
| `Restart` | `409 Conflict` | `{"recovery":"restart"}` | Starts the ceremony again as a new operation |
| `Lookup` | `500 Internal Server Error` | `{"recovery":"check"}` | Loads the current state, such as the account page. It never sends the request again: the first attempt can have committed |
| `Verify` | `403 Forbidden` | `{"recovery":"verify"}` | Signs in again with a passkey, then starts the change again ([Fresh user verification](accounts.md#fresh-user-verification)) |
| `Forget` | `410 Gone` | `{"recovery":"forget"}` | A removal or an erasure ended the passkey of the sign-in. Tells the provider to forget it, then signs in with another passkey ([Remove a passkey](accounts.md#remove-a-passkey)) |
| `Refuse` | `403 Forbidden` | `{"recovery":"refuse"}` | Stops this request |

`Lookup` is not `503 Service Unavailable`, because a client can send a request again after a `503`.

Each refusal of a request has the body `{"recovery":"refuse"}`:

| Refusal | Cause | Status |
| --- | --- | --- |
| `Refusal::Method` | A state change, or a request of a client that is no browser, has a safe method | `403 Forbidden` |
| `Refusal::Origin` | `Origin` is missing, repeated, or not the origin of the site. A request of a client that is no browser has one | `403 Forbidden` |
| `Refusal::FetchSite` | `Sec-Fetch-Site` is missing, repeated, or not `same-origin`. A request of a client that is no browser has one | `403 Forbidden` |
| `Refusal::ContentType` | The body is not `application/json` | `415 Unsupported Media Type` |
| `Refusal::BodyBytes` | The body is longer than `bytes_max` | `413 Content Too Large` |
| `Refusal::Cookie` | A cookie of the site is repeated, or its value is not valid. A request of a client that is no browser has a cookie | `400 Bad Request` |
| `Refusal::Redirect` | The target of a redirect is not a path of the site | `400 Bad Request` |

The cost class of each check is `Parse` ([Admit rsauthnz work](admission.md)). Its work is linear in the bytes of the
fields that it reads, which the server bounds.

### Return a problem

A handler returns `Result<Response<Vec<u8>>, Problem>`. `?` gives a `Problem` from each `Refusal` of the binding and
from each error of rsauthnz with a recovery (the trait `transition::Recover`), so the handler converts no error
itself. On `Err(problem)`, return `problem.response(&site)`.

| `Problem` | Response |
| --- | --- |
| `Refusal(refusal)` | `refusal.response()` |
| `Recovery(recovery)` | `problem(recovery)` |
| `Caused(recovery, cause)` | `problem(recovery)`, whose body also has the `type` of the cause, such as `{"type":"…/problems.md#name-taken","recovery":"refuse"}`: `?` gives it from an error whose `Recover::cause` is not `None` ([Problem types](problems.md)) |
| `Unauthorized { token }` | `401` with the challenge of RFC 9728, which names the resource metadata of the site, `invalid_token` when the request had a token, and the `DPoP` scheme with its algorithms: `routes.agent` gives it for a request with no valid credential, and for a `DPoP` request whose proof refuses or whose token binds another key |
| `Busy` | `503` with `Retry-After: 1` and the body of `problem(Recovery::Restart)`: give it when the host has no room for the request, or when its custody cannot serve now. Nothing committed, so the client can send the request again ([the limits of the web example](web-example.md#limits)) |
| `Backend` | The response of `Busy`: the `Auth` refuses your [backend](backend.md#answer-a-problem) itself, not the request. Log it, and correct the backend |
| `RefreshAssertion` | `401` with `{"recovery":"refresh"}`: the request has no assertion of a session, or one that ended. The [browser adapter](browser-adapter.md) refreshes it, and sends the request once more |
| `SignedOut(name)` | `problem(Recovery::Refuse)`, and the cookie `name` cleared: give it when the session cookie is not valid, or its session is unknown, ended, or reused ([Check each request](sessions.md#check-each-request)) |

The example of the `Problem` documentation, which `cargo xtask test` runs, returns a stale verification as
`{"recovery":"verify"}`, a failed read as `409`, and a signed-out session with its cookie cleared.

### Lost responses

The server owns `Recovery::Lookup`, because only the server holds the operation of the proposal (`Outcome::Unknown`).
The browser does not know the operation, so it cannot resolve the outcome itself. After a lost response, look up the
operation with `Driver::lookup` when the driver serves again, within the time that the request can wait. A lookup
that the driver refuses is a `driver::InDoubt`, and `?` gives it `Recovery::Lookup`. Then answer the same request with
the result of the lookup:

| `Lookup` | Response |
| --- | --- |
| `Committed(receipt)` | The response of the commit, such as the session cookie of `opening.release(&Outcome::Accepted(receipt))` |
| `Refused(error)` | `problem(error.recovery())` |
| `Unknown`, or the driver does not serve in time | `problem(Recovery::Lookup)` gives `{"recovery":"check"}` |

The route set and `Slot::commit` recover a lost response through `Driver::commit`, which starts the driver again and
recovers the operation once. A proved commit gives its receipt, with no artifact. A proved absence gives `409` with
`{"recovery":"restart"}`. Only an outcome that stays unknown gives `{"recovery":"check"}`.

A request that stops while the store works on its commit, such as the request of a client that disconnects, gets no
response, and its outcome is unknown. The store never gets that commit again. The next request that takes the same
driver first starts the driver again, which settles the cut commit ([The commit driver](restore.md#the-commit-driver)).

After `{"recovery":"check"}`, load the current state. For a sign-in, check the account page with the browser's existing cookie.
Keep the original operation unresolved if its receipt is missing. Never send its one-use request again.

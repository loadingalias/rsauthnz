# Use the browser adapter

The browser adapter is one JavaScript module, `rsauthnz-http/browser/rsauthnz.js`, with no dependency and no build
step. It runs the passkey ceremonies of [Register a passkey and sign in](passkeys.md) in the browser. It fetches the
options from the server and calls the WebAuthn API. Then it sends `credential.toJSON()` back as a JSON state change. It also
calls the Signals API, so that a password manager stays in step with the passkeys of the server. The browser runs each
ceremony, and the server checks and commits it. The page of the [web example](web-example.md) uses the module.

The module is under 16 KiB and under 5 KB with gzip. The adapter needs no WebAssembly, local database, or framework.
The [approval component](#show-an-approval-with-the-component), [provider callback](provider-sign-in.md#the-short-path)
and [logout return page](provider-sign-in.md#send-the-person-to-the-provider) each load a separate module when needed.

## Before you start

- Mount the HTTP binding ([Mount the HTTP binding](http-binding.md)). The route set of an `Auth` serves each path that
  the calls of [The short path](#the-short-path) use ([The route set](http-binding.md#the-route-set)).
- Each state change uses a same-origin `POST`. The FedCM finish sends `application/jwt`.
  Other changes in this module send `application/json`.
- For a ceremony of the explicit path, give the server one path for the options and one path for the finish. Each path
  answers with JSON: the options, or the result of the finish. Answer a refusal or an outcome with `problem(recovery)`
  or `refusal.response()`.

## Serve the module

The route set serves the module at `/rsauthnz.js`. Without it, serve `rsauthnz_http::browser_module()` at a path of
the site. It is a `200 OK` response with `Content-Type: text/javascript; charset=utf-8`. Load it as a module:

```html
<script type="module">
  import { signIn, Problem } from "/rsauthnz.js";
</script>
```

## The short path

With the route set, each journey is one call:

| Call | Route | Result |
| --- | --- | --- |
| `signUp(name)` | `/sign-up/options`, `/sign-up/finish` | A new account with the name and its first passkey. No session: sign in next |
| `signIn()` | `/sign-in/options`, `/sign-in/finish` | The session cookie ([Sign in](#sign-in)) |
| `providerSignUp(issuer, name)` | `/provider/sign-up` | Go to the [provider](quickstart.md#sign-in-with-a-provider). A linked identity signs in to its account |
| `providerSignIn(issuer)` | `/provider/sign-in` or `/provider/fedcm/options` and `/provider/fedcm/finish` | Sign in with a linked identity. See [FedCM and redirect results](provider-sign-in.md#sign-in-with-fedcm) |
| `linkProvider(issuer)` | `/provider/link` | Go to the provider to link an identity. Needs fresh verification |
| `connectProvider(issuer)` | `/provider/connect` | Go to the provider for the consent to its [API](provider-sign-in.md#request-provider-api-access). The identity needs a link |
| `providerLinks()` | `GET /provider/links` | An array of `{ issuer, subject }`, or `[]` with no session |
| `unlinkProvider(link)` | `/provider/unlink` | Remove a listed link after fresh verification. The last sign-in method stays |
| `providerSignOut()` | `/provider/sign-out`, then a form POST to the provider | End this session and ask the [provider to sign out](provider-sign-in.md#sign-out-with-a-provider). Register the return address first. |
| `signOut()` | `/sign-out` | The session ends |
| `session()` | `GET /session` | `{ rpId, userId, name, displayName }` of the session, or `null` with no session |
| `sessions()` | `GET /sessions` | Each session of the account: `{ key, current, client, started, used }`, or `[]` with no session |
| `revoke(key)` | `/sessions/revoke` | The session `key` ends. Another session than this one needs a fresh user verification |
| `asserted(send)` | Application request and, when needed, `POST /sessions/assertion` | Refreshes a browser assertion before use and repeats once after the backend requests a refresh. [Session assertions](sessions.md#check-an-application-request-without-a-store-read) |
| `renew()` | `/sessions/renew` | A new identifier for this session |
| `account()` | `GET /account` | `{ rpId, userId, name, displayName, passkeys, sessions, next, retired }`, each passkey `{ id, name, retired }`, the first page of the sessions, `next` when `sessions()` gives more, and `retired` the names of the primitives that the site retired, or `null` with no session |
| `activity(after)` | `GET /activity` | The newest [changes of the access](accounts.md#show-the-activity-of-an-account) of the account: `{ activity, next }`, each change `{ action, time, client, agent }`, or `null` with no session. Give `next` for the page after it |
| `addPasskey()` | `/passkeys/add/options`, `/passkeys/add/finish` | Another passkey of the account. Needs a fresh user verification |
| `renamePasskey(id, name)` | `/passkeys/rename` | The passkey `id` has the name `name`. The call gives the name in NFC, so the form that the person types does not matter |
| `removePasskey(id)` | `/passkeys/remove` | The server never accepts the passkey again, and the call tells the provider with `signalDeleted`. Needs a fresh user verification |
| `renameAccount(name, displayName)` | `/account/rename` | The new names, which the call gives to the provider with `signalRenamed`. The call gives the display name in NFC. A new name needs a fresh user verification |
| `exportAccount()` | `/account/export` | The data of the account as one object, such as for a download ([Export an account](accounts.md#export-an-account)). Needs a fresh user verification |
| `eraseAccount(name)` | `/account/erase` | The account ends [for good](accounts.md#erase-an-account), and the call tells the provider with `signalAccepted`. `name` must be the name of the account: ask the person to type it. Needs a fresh user verification |
| `invite(name)` | `/invitations` | The invitation of a new account with the name: a value for its recipient |
| `activate(invitation)` | `/invitation/options`, `/invitation/finish` | The account of the invitation and its first passkey. No session: sign in next |
| `recoveryCode()` | `/recovery-code` | A new recovery code, which ends the earlier one. Show it once. Needs a fresh user verification |
| `recover(name, code)` | `/recover/options`, `/recover/finish` | A new passkey and a session. Each other passkey and session of the account ends, and the code too |
| `cliRequest(code)` | `/cli/request` | The CLI of the user code, for the review: `{ name, account, accountId, fingerprint, loopback, approved }` |
| `cliApprove(code, accountId)` | `/cli/approve` | The approval by the reviewed account. `{ redirect }` for a CLI that listens on this computer: send the browser there. Needs a fresh user verification |
| `cliDecline(code)` | `/cli/decline` | The request of the user code ends |
| `agentRequest(code)` | `/agents/request` | The agent of the user code, for the review: `{ agent, workload, name, fingerprint, route, loopback, approved, created, ends, account, accountId }`. Show the verified `workload` first, and the `name` as the claim of the agent |
| `agentApprove(code, accountId)` | `/agents/approve` | The approval by the reviewed account: `{ redirect }` to the listener of the agent, or `{}`. Needs a fresh user verification |
| `agentDecline(code)` | `/agents/decline` | The request of the user code ends |
| `pairingCode()` | `/agents/offer` | A new pairing code, which the person copies into their own agent. Show it once. Needs a fresh user verification |
| `approveWorkload({ name, issuer, subject, claims, permissions, deadline })` | `/agents/workload` | The approval of a [workload](agent-enrollment.md#approve-a-workload-once), such as a CI workflow, for each of its runs until the `Date` `deadline`: `{ agent, permissions, deadline }`. Put `agent` into the workflow. Needs a fresh user verification |
| `revokeAgent(agent)` | `/agents/revoke` | The agent and each of its grants end. While an open hold can still commit its effect, it gives `{ until, holds }`: show each hold with its `operation` and its `deadline` |
| `agents()` | `GET /agents` | Each agent of the account: `{ agent, workload, name, fingerprint, route, created, grant }`, with `grant` `{ revision, parent, permissions, allowance, deadline, issued, lastUse, spent }`, or `null` for an agent with no access. Show the `workload` `{ issuer, subject, claims }` first. Each time is in Unix seconds |
| `grant(agent, permissions, deadline)` | `/grants` | The grant of `permissions` (`[{ resource, action, approval }]`) until the `Date` `deadline`. Needs a fresh user verification |
| `revokeGrant(agent)` | `/grants/revoke` | The grant ends, and the next request of the agent refuses. It gives `{ until, holds }` as `revokeAgent` |
| `authorization(query)` | `/oauth/authorization` | On the consent page: the OAuth request, `{ client, resource, requested }`, with `client` `{ id, name, described }`. Show the host `described` beside the name of a client of a metadata document. A request that is not valid sends the browser back to its client. `query` defaults to `location.search` |
| `approveClient(permissions, deadline, query)` | `/oauth/approve` | The approval with the permissions that the person chose, then the browser goes to the client. Needs a fresh user verification |
| `denyClient(query)` | `/oauth/deny` | The browser goes to the client with `access_denied` |
| `approvals()` | `GET /approvals` | What [waits for the decision](operation-approval.md#list-what-waits-for-the-owner) of the person: `{ approvals, requests }`, or `null` with no session |
| `approvalReview(query)` | `/approvals/review` | On the approval page: the pending instances of `query`, `?instance=` once for each, for their owner: `{ agent, expires, set, operations, options }`, with each operation `{ instance, audience, action, resource, operation, expires }`. `query` defaults to `location.search`. The [approval component](#show-an-approval-with-the-component) renders the card of each `operation`. A page that renders its own cards shows the title, and each field with its label and its value, as text |
| `approvalApprove(review)` | `/approvals/approve` | The approval of the set of `review` with one passkey assertion and user verification, then `{ instances }`, each approved instance. An instance that ended before the approval gets none |
| `approvalDeny(review)` | `/approvals/deny` | The denial of the set of `review`, then `{}`. Each new request of its agent refuses until the end of its cool-down |

`addPasskey`, `activate`, and `recover` take the `{ signal, consent }` of [Register](#register).
[Quickstart: passkeys and sessions](quickstart.md) gives a complete page with these calls.

## Sign in

Call `signIn()` from the click of a sign-in button. Its `options` and `finish` paths default to the routes of the route
set. Give `signIn({ options, finish })` for other paths. The call fetches new options, calls
`navigator.credentials.get()`, and sends the credential to `finish`. It gives the JSON of the finish response, or throws
a `Problem`. When the server answers `forget`, the passkey was removed. The call then tells the provider to forget it
(`signalUnknownCredential`) before it throws, so the page needs no code for it.

For the autofill of conditional mediation, give the username input `autocomplete="username webauthn"`. On page load,
call `signIn({ conditional: true, signal })`. The browser offers each passkey of the site in the
autofill, and the call waits until the user picks one. A challenge ends after 300 seconds, so the call gets new
options when the challenge of the earlier ones ends. Before an explicit sign-in, abort the conditional call with its
`AbortController`. In a browser with no conditional mediation, the call gives `null` at once: show the explicit
sign-in.

## Register

Call `register({ options, finish, body })`. `body` is the JSON of the start request, such as the invitation value of
an activation ([Activate an invitation](accounts.md#activate-an-invitation)), or the account name and the code of a
recovery ([Recover](recovery.md#recover)). The call calls `navigator.credentials.create()` and sends the credential to `finish`.

With `conditional: true`, the browser can create a passkey with no prompt, for a user who just signed in another way
(conditional create, an upgrade). In a browser with no conditional create, the call gives `null`. Conditional create
can register with no user verification, and the passkey profile requires it: the server then refuses the
registration with `Error::UserVerification`. Offer the explicit registration after such a refusal.

`consent(publicKey)` is an optional function of each call. The module calls it with the parsed options before the
authenticator, and a result of `false` stops the ceremony with `null`.

## Make a change

Call `change(path, body)` for a state change with no ceremony, such as a rename, the removal of a passkey, or a
sign-out. It sends a same-origin `POST` with the JSON `body`, and gives the JSON of the response, or throws a
`Problem`. A request that gets no response can have committed, so its recovery is `check`. Give
`{ signal }` as the third argument to abort it.

## Handle a problem

Each refusal of the server, and each request that gets no response, throws a `Problem`. Its `recovery` names the
action of the page, and its `status` is the HTTP status, or 0 when no response arrived. Its `message` is
`rsauthnz: <recovery> (<status>)`, such as `rsauthnz: refuse (403)`: a text for a log, not for a person. Its `type` is the
[problem type](problems.md) of a refusal with a cause, such as a URI that ends in `#name-taken`, or undefined:

| `recovery` | Cause | The page |
| --- | --- | --- |
| `restart` | Nothing committed, such as a conflict or a challenge that ended. With the `status` 503, the host had no room for the request | Starts the ceremony again. After a 503, it waits first. The options request of a ceremony asks again by itself: up to 5 attempts, each after the `Retry-After` of its 503, at most 10 seconds |
| `check` | The outcome is unknown: the server could not resolve it, or the finish got no response | Loads the current state, such as the account page. It never sends the request again |
| `verify` | The change needs a fresh user verification ([Manage accounts](accounts.md#fresh-user-verification)) | Calls `signIn` again, which replaces the session, then starts the change again |
| `forget` | A removal ended the passkey of the sign-in ([Remove a passkey](accounts.md#remove-a-passkey)). `signIn` has called `signalDeleted` for it already | Asks for a sign-in with another passkey |
| `refuse` | The server refused the request | Stops, and shows the refusal |

A finish that gets no response can have committed, so its recovery is `check`. An abort of the `signal` of a request
that commits nothing, such as the options of a conditional sign-in, stays an `AbortError`.

## Show an approval with the component

The approval component is a second module, `rsauthnz-http/browser/approval.js`, with no build step. It defines the
element `<rsauthnz-approval>`. The element shows the card of each pending [operation approval](operation-approval.md) of
a set of one agent, and approves the set with one passkey assertion and user verification. It imports `./rsauthnz.js`
and nothing else.

The route set serves it at `/rsauthnz-approval.js`. Without the route set, serve `rsauthnz_http::approval_component()`
in the same directory as `browser_module()`. The approval page needs no script of its own:

```html
<html lang="en">
<rsauthnz-approval></rsauthnz-approval>
<script type="module" src="/rsauthnz-approval.js"></script>
```

| Attribute | Use |
| --- | --- |
| `query` | The query that names the pending instances, `?instance=…&instance=…`, at most 8 of one agent. The default is the query of the page |
| `time-zone` | An IANA zone, such as `Europe/Berlin`, for each time on the card. The default is the zone of the device. A zone that the browser does not know refuses the card |

Each card shows the title of the type, and each field with its label and its value. The title of each card labels it.
The element formats numbers and times for the `lang` of the element or of its nearest ancestor. Give the page the
language of the labels of the type. An amount shows its exact digits, also above 2^53 − 1. A text field shows as quoted
text, followed by "from the request". [Declare a type of operation](operation-approval.md#declare-a-type-of-operation)
gives the card of each kind. Below the cards, the element shows two buttons: **Approve with a passkey** and **Deny**.
Each button acts on each card. A card with a value that its kind cannot render shows nothing and no button. After an
approval in which an instance ended, the status gives the number of approved cards, such as "Approved 2 of 3. The others
ended.".

Each event bubbles:

| Event | When | `detail` |
| --- | --- | --- |
| `reviewed` | The cards and their buttons show | The answer of `approvalReview`. Show the context of the request beside the card, such as the agent |
| `approved` | The approval committed | None |
| `denied` | The denial committed | None |
| `failed` | The review, the approval, or the denial failed, or the card cannot render | The error: a `Problem` of the routes, a `DOMException` of the passkey step, or another `Error` for a card that the element cannot render |

After a `DOMException` of the passkey step, such as a cancel, the element sent nothing, so the buttons stay for a new
attempt. After a `Problem`, the buttons go, and the status shows the action of its recovery. The element never sends
an approval or a denial again by itself.

The element has no inline script and no inline style: its style is a constructed style sheet. Thus it runs under
`Content-Security-Policy: default-src 'self'`. The card takes the color and the font of the page. The words of the
element are in English: "Approve with a passkey", "from the request", and its status lines.

## Keep the password manager in step

The Signals API of WebAuthn Level 3 tells the password manager what the server holds. Each function gives `false` in
a browser with no Signals API, and `true` after the call. Give each ID as base64url text. A call reaches only the
provider of its browser. So call `signalAccepted` and `signalRenamed` at each sign-in too: a provider on another
device then learns a change at the next sign-in there.

| Function | When | Signals API call |
| --- | --- | --- |
| `signalDeleted({ rpId, credentialId })` | After the deletion of a passkey. `removePasskey` calls it, and `signIn` calls it after `forget` | `signalUnknownCredential` |
| `signalAccepted({ rpId, userId, credentialIds })` | After a change of the passkeys of an account, and at each sign-in. `userId` is the user handle. `credentialIds` holds each passkey of the account: the provider hides each other one | `signalAllAcceptedCredentials` |
| `signalRenamed({ rpId, userId, name, displayName })` | After a rename of the account ([Rename an account](accounts.md#rename-an-account)), which `renameAccount` calls, and at each sign-in | `signalCurrentUserDetails` |

`capabilities()` gives the client capabilities of the browser, such as `conditionalGet` and `conditionalCreate`.

## Serve several domains

An application on several domains uses one relying party ID, such as `app.example`, also from `https://app.example.de`.
WebAuthn Level 3 calls these related origins.

1. List the other origins: `RelyingParty::new(...)?.with_related(&["https://app.example.de"])?`. Each one is
   `https://` and a domain name in lowercase, with a port only when it is not 443. A response from a related origin
   then verifies, and a response from an origin that the relying party does not list refuses with `Error::Origin`.
2. At the host of the relying party ID, serve `rsauthnz_http::related_origins(&rp)` for a `GET` of
   `RELATED_ORIGINS` (`/.well-known/webauthn`). The document is `{"origins":["https://app.example.de"]}`. The browser
   of a related origin fetches it before it accepts the relying party ID.

`with_related` takes at most `RELATED_MAX` (32) origins. It refuses the origin of the site and a repeated origin. A
browser takes the related origins of at least five registrable domains, and it can ignore the others.

## Support

A test on this Mac checks that the module imports nothing and stays under 16 KiB. The page case of `cargo xtask
portable` shows the approval component under `Content-Security-Policy: default-src 'self'` in Chrome 159, Firefox 162,
and Safari 27.2 on this Mac ([Check the portable core](portable-core.md#check-the-portable-core)). A card of each
kind equals its expected lines, a value with markup shows as text, and four cards that cannot render show no card and
no button. No browser test runs a passkey approval through the element, and no accessibility check of WCAG 2.2 AA
ran on it. Another test checks the document of
related origins in the format of WebAuthn Level 3. The ceremony tests on this Mac verify a registration and a
sign-in from a related origin. The web example records browser and provider results for each operation that ran.
[Web example support](web-example.md#support).

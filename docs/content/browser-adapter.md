# Call the site from a page

The route set serves one JavaScript module at `/rsauthnz.js`. Each call runs one journey of a person: it asks the server,
opens the passkey prompt, and sends the result. The module has no dependency and no build step, and it is about 5 KB with gzip.

```html
<script type="module">
  import { session, signIn, Problem } from "/rsauthnz.js";
</script>
```

The [quickstart](quickstart.md#the-page) shows a complete page.

## The calls

A star marks a call that needs [a sign-in in the last 5 minutes](accounts.md#fresh-user-verification). Without it, the call
throws a [`Problem`](#handle-a-problem) with the recovery `verify`. With no session, `session()`, `account()`, `activity()`,
and `approvals()` give `null`, and a list is empty. Each other call that needs a session throws `verify`. Each time in an
answer is in Unix seconds.

### Sign up, sign in, and recover

| Call | What it does |
| --- | --- |
| `signUp(name)` | Makes an account and its first passkey. It opens no session: call `signIn()` next |
| `signIn()` | Signs in with a passkey |
| `signOut()` | Ends this session |
| `invite(name)` | Gives an [invitation](accounts.md#issue-an-invitation) for a new account. Send it to its recipient |
| `activate(invitation)` | Makes the account of an invitation and its first passkey. Call `signIn()` next |
| `recoveryCode()` * | Gives a new [recovery code](recovery.md), and ends the earlier code. Show it once |
| `recover(name, code)` | Makes a new passkey and signs in. Each other passkey and session ends, and the code too. Show a new code next |

### The account and its sessions

| Call | What it does |
| --- | --- |
| `session()` | `{ rpId, userId, name, displayName }` of the signed-in account |
| `account()` | The members of `session()`, with `passkeys`, `sessions`, and `retired` for an [account page](accounts.md) |
| `sessions()` | `[{ key, current, client, started, used }]` |
| `revoke(key)` * | Ends a session. The session of this page needs no recent sign-in |
| `asserted(send)` | Sends a request of your application [with an assertion](sessions.md#check-a-request-without-a-store-read) |
| `activity(after)` | `{ activity, next }`: the newest [changes of the account](accounts.md#show-the-activity-of-an-account). Give `next` for more |
| `addPasskey()` * | Adds a passkey |
| `renamePasskey(id, name)` | Names a passkey |
| `removePasskey(id)` * | Ends a passkey for good. The password manager forgets it |
| `renameAccount(name, displayName)` * | Changes the names, also in the password manager. A new display name alone needs no recent sign-in |
| `exportAccount()` * | Gives the [data of the account](accounts.md#export-an-account) as one object |
| `eraseAccount(name)` * | [Ends the account](accounts.md#erase-an-account) for good. Ask the person to type the name. With `{ until, holds }`, an [open hold](budgets.md#wait-for-open-holds-after-a-revocation) can still commit |

### Identity providers

The first four calls send the browser to the provider, which sends it back to `/`.

| Call | What it does |
| --- | --- |
| `providerSignUp(issuer, name)` | Makes an account, or signs in to the account of a known identity |
| `providerSignIn(issuer)` | Signs in, with [FedCM](provider-sign-in.md#sign-in-with-fedcm) when the browser and the provider have it |
| `linkProvider(issuer)` * | Links an identity to the account |
| `connectProvider(issuer)` | Asks for the consent to the [API of the provider](provider-api.md) |
| `providerLinks()` | `[{ issuer, subject }]` |
| `unlinkProvider(link)` * | Ends a link. The last way to sign in stays |
| `providerSignOut()` | Ends this session, and [asks the provider to sign out](provider-sign-in.md#sign-out-with-a-provider) |

### Agents, OAuth clients, and CLIs

`terms` is `{ permissions: [{ resource, action, approval, budget }], deadline, allowance }`. The deadline is a `Date`.
[Grants](grants.md#give-a-grant) explains each member.

| Call | What it does |
| --- | --- |
| `pairingCode(terms)` * | Gives a code that [enrolls one agent](agent-enrollment.md#pair-an-agent), with an optional first grant. Show it once |
| `agentRequest(code)` | The agent of a user code, for the review of the person |
| `agentApprove(code, accountId, terms)` * | Approves the agent, with an optional first grant. Follow `redirect` in the answer |
| `agentDecline(code)` | Ends the request |
| `approveWorkload(workload)` * | [Approves a workload](agent-enrollment.md#approve-a-workload-once), such as a CI workflow, for each of its runs |
| `agents()` | The agents with their grants, for a [page of the active access](grants.md#show-the-active-access) |
| `grant(agent, terms)` * | Gives a grant, which replaces the earlier grant of the agent |
| `revokeGrant(agent)`, `revokeAgent(agent)` | Ends the grant, or the agent. With `{ until, holds }`, an [open hold](budgets.md#wait-for-open-holds-after-a-revocation) can still commit |
| `approvals()` | What [waits for the person](operation-approval.md#list-what-waits-for-the-owner): `{ approvals, requests }` |
| `approvalReview()`, `approvalApprove(review)`, `approvalDeny(review)` | The steps of the [approval component](#show-an-approval-with-the-component), for a page with your own cards |
| `authorization()` | The OAuth request of your [consent page](bearer-bridge.md#show-the-consent-page): `{ client, resource, requested }` |
| `approveClient(terms)` *, `denyClient()` | Sends the browser back to the client, with a code or with a refusal |
| `cliRequest(code)` | The [CLI](cli.md#enroll-the-cli-from-a-browser) of a user code, for the review of the person |
| `cliApprove(code, accountId)` * | Approves the CLI. Follow `redirect` in the answer |
| `cliDecline(code)` | Ends the request |

## Handle a problem

Each refusal, and each request with no answer, throws a `Problem`. Its `recovery` tells the page what to do:

| `recovery` | The page |
| --- | --- |
| `restart` | Starts the action again. Nothing changed. For the `status` 503, it waits first |
| `check` | Loads the current state. The change can be committed, so the page never sends the request again |
| `verify` | Calls `signIn()`, and then starts the action again |
| `forget` | Asks the person to sign in with another passkey. The password manager already forgot this one |
| `refuse` | Stops, and shows the refusal |

`status` is the HTTP status, or 0 with no answer. `type` names the cause of some refusals, such as a name that another account
has ([Problem types](problems.md)). `message` is for a log and not for a person. A cancelled passkey prompt throws the
`DOMException` of the browser instead.

## Offer a passkey in the autofill

Give the name field `autocomplete="username webauthn"`. When the page loads, start a conditional sign-in:

```js
const autofill = new AbortController();
signIn({ conditional: true, signal: autofill.signal }).then((account) => account && show(), () => {});
```

The call waits until the person selects a passkey from the autofill. In a browser with no conditional sign-in, it gives `null`
at once, so the button stays the only way. The handler of the button must call `autofill.abort()` before `signIn()`. The abort
makes the first call throw an `AbortError`, which the page ignores.

## Run your own ceremony

For a route of your own, `signIn({ options, finish })` and `register({ options, finish, body })` take the paths of its two steps.
`change(path, body)` sends each other state change as JSON. Each call also takes a `signal`.

- `consent: (publicKey) => boolean` runs before the passkey prompt. After `false`, the call gives `null`.
- `register` with `conditional: true` can add a passkey with no prompt, just after another sign-in. The browser or the server
  can refuse it, so also offer `addPasskey()`.
- `capabilities()` gives what WebAuthn in this browser can do.
- `renew()` renews the session. The [adapter calls it](sessions.md#set-how-long-a-session-lives) when a renewal is due.

## Show an approval with the component

A second module defines the element `<rsauthnz-approval>`. It shows the card of each [operation](operation-approval.md) that
waits, and it approves all cards with one passkey. An approval page needs no script of its own:

```html
<!doctype html>
<html lang="en">
<title>Approve</title>
<rsauthnz-approval></rsauthnz-approval>
<script type="module" src="/rsauthnz-approval.js"></script>
```

- `lang` of the page selects the form of the numbers and the times. The buttons and the status are in English.
- The attribute `time-zone`, such as `Europe/Berlin`, sets the zone of the times. The default is the zone of the device.
- The attribute `query` names the operations, `?instance=…&instance=…`. The default is the query of the page.
- The element takes the color and the font of the page. It runs under `Content-Security-Policy: default-src 'self'`.
- If the element cannot show a value exactly, it shows no card and no button.

Four events bubble from the element:

| Event | When |
| --- | --- |
| `reviewed` | The cards show. `detail` is the answer of `approvalReview`, with the `agent` that you can show beside the cards |
| `approved`, `denied` | The decision committed |
| `failed` | `detail` is the error. After a cancelled passkey prompt, the buttons stay for a new attempt |

## Keep the password manager in step

The password manager of a person shows old passkeys and old names until a page tells it the current state. `removePasskey`,
`renameAccount`, `eraseAccount`, and `signIn` do this for their own change. A password manager on another device learns it only
from a page there. So after each sign-in, call:

```js
import { account, signalAccepted, signalRenamed, signIn } from "/rsauthnz.js";
await signIn();
const { rpId, userId, name, displayName, passkeys } = await account();
await signalAccepted({ rpId, userId, credentialIds: passkeys.map((passkey) => passkey.id) });
await signalRenamed({ rpId, userId, name, displayName });
```

Always give the full list of the passkeys: the password manager hides each other passkey. For one ended passkey, call
`signalDeleted({ rpId, credentialId })`. Each call gives `false` in a browser with no Signals API.

## Tested browsers

The approval component shows its cards in Chrome 159, Firefox 162, and Safari 27.2. No screen reader check of it ran. The
[web example](web-example.md#support) lists the browsers and password managers that ran each ceremony.

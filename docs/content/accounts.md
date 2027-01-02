# Build an account page

On an account page, a person checks and changes their names, passkeys, sessions, and other access. The element
[`<rsauthnz-account>`](components.md) is a complete page. This guide explains each value and each change, and gives the calls of the
[browser adapter](browser-adapter.md#the-account-and-its-sessions) for a page of your own.

## Show the account

```js
import { account } from "/rsauthnz.js";
const { name, displayName, passkeys, sessions, retired } = await account();
```

Each passkey is `{ id, name, provider, client, created, used, synced, retired }`, and each session is
`{ key, current, client, started, used }`. Times are Unix seconds.

- **The name of a passkey.** Show the first value that exists: `name`, which the person gave, then `provider`, such as
  `Apple Passwords`, then `client` with the day of `created`. A site can give [another table](../../src/auth/mod.rs) of providers.
- **The last use.** For a passkey, `used` is the start of a UTC day, so show it as a day in UTC. For a session, it can be older
  than the last request by at most half of the [idle time](sessions.md#set-how-long-a-session-lives).
- **`synced`** is false for a passkey that is on one device only. When it is the only passkey, ask for a second one or for a
  [recovery code](recovery.md).
- **`client`** is a browser and an operating system, such as `Chrome on macOS`. The site keeps only this label of a request.
- **`retired`** names each algorithm that the site [no longer accepts](algorithm-retirement.md), and it marks each passkey of one.

Put each name in `textContent`, never in `innerHTML`.

## Fresh user verification

A sensitive change needs a sign-in in the last 5 minutes, in which the device verified the person. So a stolen session cannot
make it. The [calls with a star](browser-adapter.md#the-calls) need it. Without it, the call throws a `Problem` with the
recovery `verify`, and nothing changed. The element then asks for the passkey, and makes the change again. On a page of your own:

```js
async function run(change, confirm) {
  again.hidden = true;
  try {
    if (confirm) await signIn();
    await change();
  } catch (error) {
    if (error.recovery !== "verify") throw error;
    again.onclick = () => run(change, true);
    again.hidden = false;
  }
}
remove.onclick = () => run(() => removePasskey(id));
```

Use a button such as `again`, because a browser can refuse a passkey prompt that no click started. The new sign-in replaces the
session.

- A sign-in with a provider counts only when the provider [states its time](provider-sign-in.md#fresh-verification). Each other
  one permits only [the first passkey](#add-the-first-passkey).
- The session of a [recovery](recovery.md) counts for its first 5 minutes.
- For an action of your application, set `max_age` in [the permit of your policy](authorization.md#write-the-policy). For a change
  that you commit yourself, use [`Fresh::check`](../../src/account/mod.rs) and `fresh.gate(&mut proposal)`.

## Add the first passkey

A person who makes an account with GitHub, Google, Entra, or Apple has no passkey, and needs one for each sensitive change. In
the 5 minutes after a sign-in there, `addPasskey()` adds the first one.

- Each other sensitive change throws a `Problem` with the type [`passkey-required`](problems.md#passkey-required). Show a button
  that calls `addPasskey()`.
- When the sign-in is older, `addPasskey()` throws `verify` with no type. Show a button that calls `providerSignIn(issuer)`.
- The provider can sign the person in with no prompt. So a person at an unlocked device can add a passkey.
- A sign-in [on another device](provider-sign-in.md#sign-in-without-a-browser-on-the-device) permits no passkey, because another
  person can start it.

## Rename an account

An account has two names:

| Name | Form | Use |
| --- | --- | --- |
| `name` | 1 to 254 ASCII letters, digits, and `.-_+@`. Uppercase becomes lowercase. An email address fits | It finds the account at a recovery. Two accounts never have the same one |
| `displayName` | 1 to 256 bytes of text in NFC, with no control or format character | Pages and password managers show it |

`renameAccount(name, displayName)` changes them. A new `name` is a sensitive change, because a thief could hide the account from
its owner. Another person can take the earlier name. If an account has the new name, the call throws a `Problem` with the type
[`name-taken`](problems.md#name-taken).

## Remove a passkey

`removePasskey(id)` ends the passkey for good, and asks the password manager to forget it.

- **A lost device.** The removal ends no session. Also [end the sessions](sessions.md#end-a-session) of the device.
- **The last way to sign in.** The site refuses its removal. A [linked provider](provider-sign-in.md#link-identities-to-accounts)
  counts as a way to sign in, and a recovery code does not.
- **An old copy.** A password manager on another device can still offer the passkey. The sign-in then fails with `forget`, and the
  password manager forgets it.

## Issue an invitation

An invitation lets one person make one account. To accept no other sign-up, give the builder `.sign_up(SignUp::InvitationOnly)`.

1. In your [policy](authorization.md#write-the-policy), permit `rsauthnz:account.invite` on `rsauthnz:site` for each person who can
   invite.
2. Show `<rsauthnz-invite>` to this person. It makes a link, and the person sends it to the recipient.
3. Serve a page with `<rsauthnz-invitation next="/">` at `/join`. It makes the account, signs in, and opens `/`.

On pages of your own, `invite("bob@app.example")` gives the part of the link after `#`, and `activate(invitation)` makes the account.
Call `activate` from a click.

Each person who has the link can use it, one time, for 24 hours. The part after `#` never goes to a server or into its log. The
activation refuses if the policy no longer permits the person who invited. After a lost answer of `invite`, make a new invitation.

For the first account, or when each administrator lost access, call `operator_invite` in a command that only you can run on the
server. It needs no signed-in person and no policy:

```rust
let invitation = auth.operator_invite(&Name::new("admin@app.example")?).await?;
println!("https://www.app.example/join#{}", invitation.as_str());
```

## Show the activity of an account

`<rsauthnz-activity>` shows each change of the access of the account, the newest first, so the person finds a change that they
did not make. The person can save a [proof](proofs.md) of each change.

On a page of your own, `activity()` gives at most 64 changes. Give its `next` to the call for the page after it.

```json
{"activity":[{"key":"c2VjcmV0…","action":"rsauthnz:passkey.sign-in","time":1800000000,"client":"Chrome on macOS",
 "agent":null,"name":null,"decision":null}],"next":null}
```

- `key` names the change for `change("/activity/proof", { key })`.
- `client` is `null` for a change that no browser session made.
- `agent` is the ID of an agent, as in `agents()`, and `name` is its name at that time.
- `decision` is the answer to an operation of the agent, with its `status`, its `operation`, and the `reason` of a denial.

| `action` after `rsauthnz:` | Change |
| --- | --- |
| `passkey.sign-in`, `oidc.sign-in` | A sign-in with a passkey, or with a provider |
| `session.revoke`, `session.reuse`, `oidc.logout` | The end of a session: by the person, after a use of an old cookie, or by the provider |
| `passkey.register`, `invitation.activate`, `passkey.remove` | A new passkey, or the end of one |
| `oidc.sign-up`, `oidc.link`, `oidc.unlink` | A new provider link, or the end of one |
| `recovery.issue`, `recovery.use` | A new recovery code, or a recovery |
| `cli.bind`, `cli.disconnect` | A new CLI, or the end of one |
| `agent.enroll`, `agent.pair`, `agent.workload`, `agent.child`, `agent.rotate`, `agent.web-key` | A new agent, an approved workload, a child of an agent, or a new key |
| `agent.revoke`, `agent.child.end`, `agent.stop`, `bridge.reuse` | The end of an agent, of a child, of each agent, or of a client whose token two parties used |
| `grant.issue`, `grant.change`, `grant.revoke`, `bridge.approve`, `bridge.token` | A grant of an agent or of an OAuth client |
| `approval.approve`, `approval.deny` | The decision on a request of an agent |

The suffix `.possible-clone` says that the passkey can be [a copy](passkeys.md#read-the-evidence-of-a-sign-in). Show an action
that your page does not know as its text.

A new name, a renewal of a session, and a request of an agent are not in the activity. A change stays for 90 days. For a longer
history, read the [audit log](storage.md#read-the-audit-log).

## Export an account

`exportAccount()` gives one object with the data that the site holds about the account. It has the names, passkeys, provider links,
CLIs, sessions, agents with their grants, and activity, and it holds no secret. Add the records of your application to the file.

## Erase an account

`eraseAccount(name)` ends the account for good: its passkeys, provider links, recovery code, sessions, CLIs, agents, and grants.
Another person can then take its name. Ask the person to type the name before the call. After a lost answer, call `session()`. It
gives `null` for an erased account.

With `{ until, holds }` in the answer, an effect with an [open hold](budgets.md#wait-for-open-holds-after-a-revocation) can still
commit. Show it at once, because the person has no session for a later lookup.

These places keep data of the account. Delete it there as your rules require:

| Place | Data | Until |
| --- | --- | --- |
| The [audit log](storage.md#read-the-audit-log), and the [receipts](receipts.md) of an auditor | The identifier of the account, and the identifiers, key fingerprints, and grants of its agents | The end of their retention |
| The [restore journal](restore.md#prepare-for-a-restore), and each snapshot of the store | The records of the account from before the erasure | You delete them |
| Open sign-ups, enrollments, and approvals | Names and public keys | Their end, at most 24 hours |
| The refresh token of each [OAuth client](bearer-bridge.md) | The identifiers of the account and of the agent | The deadline of the grant |
| The [open holds](budgets.md#hold-the-amount-for-an-effect-in-your-database) of its agents | The identifiers of the account and of the agent, and the amount. The effect can still commit | You settle each hold |
| Your application | Its own records, and the relations of a [stored policy](policy.md) | You delete them |

A restore from an earlier snapshot applies the erasure again. Never give the identifier of an erased account to another account.

## Without `Auth`

[`rsauthnz::account`](../../src/account/mod.rs) gives each step as a proposal, with a tested example. On this path, each server must
also commit the proposals of [`Records::purge`](../../src/account/erasure.rs), about one in each second. They delete what an
erasure and a recovery ended.

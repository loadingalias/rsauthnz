# Recover an account

A person who lost each passkey signs in with a recovery code, and makes a new passkey. Offer a code to each person who has only one
passkey. Without a passkey, a [linked provider](provider-sign-in.md), or a code, nobody can open the account again. You cannot
either, because the library has no reset for an operator.

## Give a recovery code

A signed-in person makes a code in the element [`<rsauthnz-account>`](components.md). On a page of your own, call `recoveryCode()`:

```js
import { recoveryCode } from "/rsauthnz.js";
code.textContent = await recoveryCode(); // Such as 3f9a-08c1-7d2e-55b0-c4a9-1e63-f087-2b5d.
```

Show the code one time, and ask the person to print it or to keep it apart from their devices. Each new code ends the earlier one.
After a lost answer, ask for a new code. The store holds only a digest, so nobody can read the code later.

## Recover the account

`<rsauthnz-sign-in>` and `<rsauthnz-recovery>` ask for the account name and the code. On a page of your own, which needs no session:

```js
import { recover, recoveryCode } from "/rsauthnz.js";
await recover(form.name.value, form.code.value);
code.textContent = await recoveryCode();
```

`recover` checks the code, makes a new passkey, and opens a session. The code then ends, so show a new one at once. The person can
type the code in uppercase or lowercase, and with or without the hyphens.

The recovery also ends all other access that a thief can have:

| Ends | Stays |
| --- | --- |
| Each other passkey, and each provider link | The account, its names, and its records in your application |
| Each session, each [CLI](cli.md), and each open approval of a CLI or of an agent | Each [agent](agent-enrollment.md) with its grants |

Ask the person to check the [active access](grants.md#show-the-active-access) of their agents next. The password manager can still
show an ended passkey. The person deletes it there.

## What a recovery proves

A thief can also use a code. So a recovered session is weaker than a passkey sign-in, and it is never phishing resistant. An action
whose [policy](authorization.md) requires a passkey refuses with `verify` until the person signs in with the new passkey. For
[sensitive changes](accounts.md#fresh-user-verification), the session counts for its first 5 minutes.

A code depends on no signature algorithm. It is also the way back after you [retire an algorithm](algorithm-retirement.md).

## When a recovery fails

| `recovery` of the `Problem` | Cause | Correction |
| --- | --- | --- |
| `refuse` | The name or the code is wrong, or a newer code or a recovery ended the code | The person checks both |
| `restart` | The person took more than 5 minutes | Start again with the same code |
| `check` | The answer is lost. The recovery can be complete | Load the account. With no session, call `signIn()` with the new passkey |

An attacker cannot guess a code, because it has 128 random bits. Each attempt costs the site one hash and at most three reads. So
limit the requests of a client in front of the site.

## Without `Auth`

[`rsauthnz::recovery`](../../src/recovery/mod.rs) gives each step, with a tested example. Its `Methods::Keep` keeps the other passkeys
and provider links of the account.

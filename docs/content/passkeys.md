# Sign people in with passkeys

A passkey is a key pair that the password manager or the security key of a person keeps for one site. The
[route set](http-binding.md) and the [browser adapter](browser-adapter.md) run each sign-up and sign-in, as the
[quickstart](quickstart.md) shows. This page gives the choices that you make for a site, and the correction of each refusal.

## Choose the domain

A passkey belongs to the relying party ID of the site for good. The default ID is the host of the origin, such as
`www.app.example`. If you can move the site to another subdomain later, set the parent domain before the first sign-up:

```rust
let builder = Auth::builder("https://www.app.example", "Example").rp_id("app.example");
```

After a change of the ID, no earlier passkey works, and the site finds no earlier account. For development, the origin can be
`http://localhost` with a port.

## What a sign-up and a sign-in do

- **Name.** The person types a name one time, at the sign-up. The first completed sign-up claims it, so a cancelled one leaves it
  free. At a sign-in, the passkey names the account.
- **Session.** A sign-up opens no session. The page calls `signIn()` next.
- **User verification.** A sign-up needs a fingerprint, a face, or a PIN. A sign-in asks for it when the device can do it. Your
  [policy](authorization.md) can require it for an action.
- **More passkeys.** An account has at most 32. A password manager that has a passkey of the account makes no second one.
- **Algorithms.** The site offers ML-DSA-65, EdDSA, ES256, and RS256, in this order, and the password manager selects one. You can
  [retire an algorithm](algorithm-retirement.md) that breaks.
- **Attestation.** The site asks for none. So you cannot accept only one model of security key.

## Read the evidence of a sign-in

`access.session().evidence()` says how the person signed in. For a decision, state the requirements in your
[policy](authorization.md#write-the-policy). Use these two signals to warn or to ask for more:

- `backup()` is `SingleDevice` for a passkey that its provider does not sync. When it is the only passkey of the account, ask the
  person to add a second one or to make a [recovery code](recovery.md). The passkey reports this value, and nothing proves it.
- `possible_clone()` is true when the signature counter of the passkey did not advance. A copy of the key can cause this, and so can
  a faulty authenticator. The sign-in succeeds, and the [activity](accounts.md#show-the-activity-of-an-account) shows it.

## When a sign-up or a sign-in fails

| The page gets | Cause | Correction |
| --- | --- | --- |
| `refuse` for each person | The page is at another origin than the builder names, or it runs in a frame of another site | Open the page at the exact origin, with its scheme and port |
| `refuse` for one passkey at a sign-in | The site does not know the passkey. A [recovery](recovery.md) ended it, or you use another store | The person signs in with another passkey, and deletes this one in the password manager |
| `refuse` with the type [`name-taken`](problems.md) | Another account has the name | The person selects another name |
| `restart` | The person took more than 5 minutes, or the server restarted | Start again |
| `forget` | The person [removed this passkey](accounts.md#remove-a-passkey) | Sign in with another passkey. The password manager forgets this one |
| `DOMException` `NotAllowedError` | The person cancelled, or the browser stopped the prompt | Let the person try again |
| `DOMException` `InvalidStateError` | The password manager has a passkey of this account | Call `signIn()` |

For a few seconds after the start of a store, a sign-in gets `503`. The adapter waits and asks again.

## Without `Auth`

[`rsauthnz::passkey`](../../src/passkey/mod.rs) gives each step as a proposal that you commit, with a tested example. It also
serves one passkey on several domains, such as `https://app.example` and `https://app.example.de`:

1. Name the other origins with [`RelyingParty::with_related`](../../src/passkey/mod.rs).
2. Serve the document of [`rsauthnz_http::related_origins`](../../rsauthnz-http/src/lib.rs) at `/.well-known/webauthn` of the first
   domain. A browser accepts at least five registrable domains.

The [web example](web-example.md#support) lists the browsers and password managers that ran.

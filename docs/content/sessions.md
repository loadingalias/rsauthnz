# Keep a person signed in

A sign-in opens a session and gives the browser an opaque `__Host-session` cookie. The [route set](http-binding.md) and the
[browser adapter](browser-adapter.md) then keep the session. This page shows how long it lives, how your routes check it, and
how it ends.

## Set how long a session lives

| Field of `Policy` | Default | Meaning |
| --- | --- | --- |
| `lifetime` | 24 hours | The time from the sign-in to the end of the session. No renewal extends it |
| `idle` | 1 hour | The time to the end of the session, from the sign-in or from the last renewal |
| `grace` | 30 seconds | The time in which the old cookie still serves after the first request with a new cookie |

The defaults are the times of AAL2 in NIST SP 800-63B-4. Give your own times to the builder:

```rust
let builder = Auth::builder("https://app.example", "Example").policy(Policy {
    lifetime: Duration::from_secs(30 * 86_400),
    idle: Duration::from_secs(2 * 86_400),
    grace: Duration::from_secs(30),
});
```

The adapter renews the session. After half of the idle time, the next call of `session()`, `account()`, or
[`asserted()`](#check-a-request-without-a-store-read) in a page gives the browser a new cookie. So a person who comes back
within half of the idle time stays signed in until the lifetime ends.

The old cookie stays valid until the first request with the new one. So a lost response of a renewal signs nobody out. The
browser continues with the old cookie, and the adapter renews again after the grace time.

Each page must therefore make one of these calls. A page of a server that renders HTML can call `session()` when it loads. A
page that stays open can send its requests through `asserted()`.

## Check the session in your route

```rust
let (access, account) = routes.session(&request).await?;
```

This check reads the store one time, so a session that ended refuses at once. The first request with a new cookie also
writes one commit. A stream can live longer than its session. Before each part of a stream, check again:

```rust
auth.sessions().confirm(&mut auth.store(), access.session(), auth.now()).await?;
```

A change that your application [commits with its own proposal](transitions.md#commit-a-proposal) can require the session.
Call `access.gate(&mut proposal)?`. Then the commit refuses if the session ended or renewed after your check.

## Check a request without a store read

The browser also gets a second cookie, the assertion. It names the account and has a tag of the site, so your backend can check
it with no store and no network. An assertion lives 60 seconds. An ended session therefore serves until the end of its last
assertion. For each action that must stop at once, use `routes.session`. The routes of rsauthnz always do.

In your route, check each request before any effect:

```rust
let checked = routes.assertion(request.headers())?;
let (namespace, id) = checked.account();
```

In the page, send each request to this route through the adapter:

```js
import { asserted } from "/rsauthnz.js";
const orders = await asserted(() => fetch("/app/orders"));
```

`asserted` gets a new assertion before the old one ends. When your route refuses with `ProblemKind::RefreshAssertion`, `asserted`
gets a new assertion and sends the request one more time. It never repeats a request whose response is lost.

- **Lifetime.** `Builder::assertions(audience, lifetime)` sets another lifetime, of at most 300 seconds.
- **Another process.** A backend in another process [gets the keys with its own credential](backend.md#check-the-request-of-a-browser).
- **Another host.** For a backend at `api.app.example`, give `routes.with_site(…)` a site with
  `with_assertion_domain("app.example")`. Then every host under this domain receives the assertion, so you must trust each one.
  The session cookie stays on the host of the sign-in.

## End a session

```js
import { revoke, sessions, signOut } from "/rsauthnz.js";
await signOut();                                                  // This session.
const others = (await sessions()).filter((item) => !item.current);
for (const { key } of others) await revoke(key);                  // Needs a sign-in in the last 5 minutes.
```

Show the `client`, `started`, and `used` of each session, so the person knows which one to end. The times are Unix seconds.

A session also ends in these cases:

- The person signs in again in the same browser. The new session replaces it.
- The account [recovers](recovery.md) or is [erased](accounts.md#erase-an-account).
- The site [retires the algorithm](algorithm-retirement.md) of its sign-in.
- The [identity provider](provider-sign-in.md#sign-out-with-a-provider) sends a sign-out.
- An operator [restores the store](restore.md). A [move](export.md) to another store ends no session.
- A request has an old cookie after the grace time. Two holders then have the session, and one can be a thief, so it ends for
  both. A thief who holds the old cookie keeps the session only while the browser never sends the new one.

The removal of a passkey ends no session. After the loss of a device, remove its passkey and end its session.

## Without `Auth`

[`rsauthnz::session`](../../src/session/mod.rs) gives each step: `Sessions::check`, `consume`, `renew`, `revoke`, and `list`. You
commit the proposals and write the cookies with [`Site::set_session`](../../rsauthnz-http/src/cookie.rs). When a check gives
`Check::Commit`, commit the proposal of `consume`, and check the cookie again.

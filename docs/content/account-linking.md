# Link provider identities to accounts

A person signs in to an account of your site through an external identity provider, makes a new account through it,
or links it to an account that they already have. The `passkey::RelyingParty` of the site (here `site_rp`) commits each
of these transitions. It takes the verified `oidc::SignIn` of [Sign in with an identity provider](provider-sign-in.md),
and each commit consumes the login transaction of that sign-in.

For a browser site, use the [provider routes and adapter calls](quickstart.md#sign-in-with-a-provider).
The steps below use the explicit API.

## The model

- A **provider identity** is the pair of an issuer and its subject.
  The subject is the signed `sub` or the decimal ID from the [OAuth user request](provider-sign-in.md#get-the-oauth-user).
  An email address, name or group never links, finds or recovers an account.
- A **provider link** joins one provider identity to one account. It is a **sign-in method** of the account, as a
  passkey is. A recovery code is no sign-in method.
- Each link has two records, as an account name has ([Manage accounts](accounts.md#the-model)):
  - The **pair record** (`Kind::ProviderLink`) holds the account. Its key holds a tag of the relying party, the
    issuer, and the subject under the key of the names ([Manage accounts](accounts.md#the-model)), so one identity
    names one account. Each link reads the absence of this record in its commit, so two links of one identity commit
    once, also on two servers. The identity is the owner of its turn ([Run several servers on one store](servers.md)).
  - The **account link** (`Kind::AccountLink`) holds the issuer and the subject under the prefix of the method
    generation of the account, as its passkeys are. `site_rp.links` lists them, and the last-anchor check counts them.
- Both records are anchors of the restore journal. A restore keeps each link that an acknowledged commit left, and it
  completes a link or a sign-up that a crash left in doubt ([Restore](restore.md)).
- An account has at most `LINKS_MAX` (16) provider links.
- A link can have a [provider API grant](provider-sign-in.md#request-provider-api-access).
  Unlink and full recovery end that grant. A new link of the same identity needs new consent.

## Before you start

- The OpenID Connect relying party of your issuers, `oidc_rp` ([Configure the
  issuers](provider-sign-in.md#configure-the-issuers)).
- The `site_rp` and the `Sessions` of your site ([Passkeys](passkeys.md), [Keep a browser session](sessions.md)).
- A commit driver on a storage binding ([Storage contract](storage.md)).

## Sign in or sign up

1. Start a login with `oidc_rp.start(issuer, intent, max_age, &custody, now, &mut random).await`
   ([Start a sign-in](provider-sign-in.md#start-a-sign-in)):
   - `Intent::SignIn(site)` for a "Sign in with" button.
   - `Intent::SignUp(site, user)` for a sign-up form. `user` is a `passkey::User`: the new account, a new
     `UserHandle::random(&mut random)`, its name, and its display name. Check the name with
     `site_rp.find(&mut store, &name)` before the start, so that the person chooses another name before the provider.
2. Run the callback, the token request, and the finish ([Sign in with an identity
   provider](provider-sign-in.md#handle-the-callback)). The finish gives `sign_in`.
3. Call `site_rp.provider_sign_in(&mut store, &sign_in, &sessions, replaces, &mut random, &mut driver).await?`.
   `replaces` is the current session of the browser, or `None`. It gives the proposal, its plan, and an `Opening`.
4. Submit the proposal with its plan. Give the outcome to `opening.release(&outcome)`, and send the session identifier
   of the accepted commit in the cookie ([Keep a browser session](sessions.md)).

The commit depends on the state of the identity at the read:

| Identity | `Intent::SignIn` | `Intent::SignUp` |
| --- | --- | --- |
| An account links it | Signs in to that account | Signs in to that account. The names of the sign-up make no account |
| No account links it | Refuses with `Error::Unlinked`: offer a sign-up or a link | Claims the name, makes the account record, writes the pair record and the account link, and opens a session, in one commit |

A sign-in reads the pair record, the account link, and the method generation of the account at their versions, so a
concurrent unlink or recovery makes it conflict. The evidence of the session has the method `Method::Provider`. It has
user verification only when the start asked for a `max_age` of at most `FRESH_MAX` ([Fresh user
verification](accounts.md#fresh-user-verification)).

After a lost response, keep the opening, and look up the operation of the proposal when the driver serves again. Never
send the sign-in again: the transaction is one-use.

## Link an identity to a signed-in account

1. On a page of the signed-in account, check its session (`access`) and start a login with
   `oidc_rp.start(issuer, Intent::Link(&access), None, &custody, now, &mut random).await`. The transaction holds the
   account.
2. Run the callback, the token request, and the finish. The finish gives `sign_in`.
3. Get a fresh user verification of the account: `Fresh::check(&access, max_age, now)` after a passkey sign-in, or
   after a provider sign-in of a linked identity that asked for a `max_age` of at most `FRESH_MAX`, such as
   `Some(Duration::ZERO)` ([Fresh user verification](accounts.md#fresh-user-verification)).
4. Call `site_rp.link(&mut store, &fresh, &sign_in, &mut random, &mut driver).await?`, and submit the proposal with its
   plan.

The commit reads the session of the verification at its version, and its deadline is the end of the verification. It
reads the absence of the pair record and of the account link, consumes the transaction, and writes both records. An
identity that an account links refuses with `Error::Linked`, also for the same account. A transaction of a sign-in or
a sign-up refuses with `Error::Purpose`, and a verification of another account than the one of the start refuses with
`Error::Fresh`. After a lost response, look up the operation of the proposal.

## List and unlink

`site_rp.links(&mut store, &handle).await?` lists the provider links of the account with the user handle `handle`, in
key order: `link.issuer()`, `link.subject()`, and `link.account()`.

To end a link, get a fresh user verification of the account, then call
`site_rp.unlink(&mut store, &fresh, &link, now, &mut random).await?` with a listed `link`, and submit the proposal with
its plan. The commit ends the account link and the pair record. It reads another sign-in method of the account at its
version, a passkey or a link, so two removals of the last two sign-in methods cannot both commit. The last sign-in
method refuses with `Error::Transition(transition::Error::LastAnchor)`, also when the account has a recovery code.
After the unlink, a sign-in of the identity refuses with `Error::Unlinked`, and the identity can link to an account
again.

A passkey removal counts provider links too: an account whose link stays can remove its last passkey ([Remove a
passkey](accounts.md#remove-a-passkey)).

## Recovery and restore

- A recovery with `Methods::End` starts a new method generation, so it ends each provider link of the account, such as
  a link that a thief added ([Recover](recovery.md#recover)). `Methods::Keep` keeps the links. An
  [erasure](accounts.md#erase-an-account) of the account ends them too. A sign-in of such an identity then refuses with
  `Error::Unlinked`, and the identity can link to an account again.
- A restore keeps each pair record and account link that an acknowledged commit left. It completes a link and a
  sign-up whose response a crash lost, once, before the store serves, under the operation identity of the proposal.
  It opens no session for a completed sign-up: the person signs in again.

## Outcomes

Each `passkey::Error` implements `transition::Recover`, so `?` gives a `rsauthnz_http::Problem`.

| Error | Cause | Recovery |
| --- | --- | --- |
| `Unlinked` | A sign-in of an identity that no account links | `Restart`: offer a sign-up or a link |
| `Purpose` | The transaction is for another intent: a link given to `provider_sign_in`, or a sign-in given to `link` | `Restart` |
| `Linked` | An account links the identity, also the account of the link | `Refuse` |
| `Taken` | Another account holds the name of the sign-up, also one that took it after the start | `Refuse`: choose another name |
| `Fresh` | The verification is of another account than the one that started the link | `Verify` |
| `Full` | The account has `LINKS_MAX` (16) links | `Refuse` |
| `Credential` | The unlink names a link that the account of the verification does not hold | `Refuse` |
| `Transition(LastAnchor)` | The unlink ends the last sign-in method of the account | `Refuse` |
| `Record` | A record has no valid form | `Refuse` |
| `Session`, `Driver`, `Transition` | The session, the driver, or the proposal refuses | The recovery of the cause |

A conflict of a commit, such as a second link of one identity, gives `Outcome::Conflict`. The transaction is consumed
only by an accepted commit, so start again.

## Limits

- A sign-in reads the pair record, account link and newest account revision.
  API consent adds one paired read for the grant and its last ended version. A sign-up also reads the name.
- A link and a recovery code each read one range of at most `LINKS_MAX` links.
  Unlink and passkey removal read the passkeys and links. Unlink also checks the grant of the link.
- The account link has no end. Expiry makes no call for the pair records and the account links.

## Support

The transitions run in the tests on this Mac (macOS aarch64), on the memory binding, against two in-test providers with
Ed25519 keys. They cover a sign-up and the later sign-ins of its identity, a callback after a commit, a sign-in whose
email address matches an account name, two links of one identity by two accounts, an unlink of the last sign-in method
with a recovery code, a passkey removal with a link that stays, a link in doubt at a restore, a recovery with
`Methods::End`, and the fresh verification of a provider sign-in. The conformance case `ProviderLink` checks the
uniqueness condition of a binding ([Run the conformance suite](conformance.md)).

The [Keycloak test](provider-sign-in.md#support) signed up an account through a native client.
Device sign-in opened that account. Linking and unlinking an existing account still use in-test providers.
